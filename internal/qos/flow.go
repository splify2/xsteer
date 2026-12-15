// Package qos классифицирует IPv4 по заголовкам, размерам и ритму пакетов.
package qos

import (
	"encoding/binary"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Class byte

const (
	Normal Class = iota
	Fast
	Bulk
)

type Rule struct {
	Protocol byte
	Port     uint16
	Class    Class
}

func ParseRule(text string) (Rule, bool) {
	p := strings.Split(text, "/")
	if len(p) != 3 {
		return Rule{}, false
	}
	port, e := strconv.ParseUint(p[1], 10, 16)
	proto := map[string]byte{"tcp": 6, "udp": 17}[p[0]]
	class, ok := map[string]Class{"normal": Normal, "xlossless": Fast, "bulk": Bulk}[p[2]]
	return Rule{proto, uint16(port), class}, ok && proto != 0 && e == nil && port != 0
}
func (r Rule) String() string {
	proto := "tcp"
	if r.Protocol == 17 {
		proto = "udp"
	}
	return proto + "/" + strconv.Itoa(int(r.Port)) + "/" + [...]string{"normal", "xlossless", "bulk"}[r.Class]
}

type key struct {
	peer  int
	a, b  uint32
	x, y  uint16
	proto byte
}
type direction struct {
	at                    int64
	bytes, packets, large uint64
	rhythm, media, small  uint8
	ssrc                  uint32
	rtpSeq                uint16
	rtp                   bool
	window                uint16
	growth                bool
	normalTCP             bool
}
type flow struct {
	side                         [2]direction
	first, last                  int64
	class                        Class
	bulk                         bool
	fastUntil, window, busyUntil int64
	volume, count                int
	id, seq                      uint32
}
type Decision struct {
	Class      Class
	Flow, Seq  uint32
	transition bool
}
type Table struct {
	mu     sync.Mutex
	flows  map[key]*flow
	serial uint32
	sweep  int64
}
type Stats struct {
	Normal, Fast, Bulk                int
	Before, After, Recovered, QueueUS uint64
}

func (t *Table) Snapshot(now time.Time, c *Counters) Stats {
	t.mu.Lock()
	defer t.mu.Unlock()
	var s Stats
	for _, f := range t.flows {
		if now.UnixMilli()-f.last > 10000 {
			continue
		}
		switch f.class {
		case Normal:
			s.Normal++
		case Bulk:
			s.Bulk++
		case Fast:
			s.Fast++
		}
	}
	s.Recovered = c.Recovered.Load()
	s.Before = c.Before.Load()
	s.After = s.Before - min(s.Before, s.Recovered)
	for stage := range stages {
		s.QueueUS = max(s.QueueUS, c.Peak(stage, now))
	}
	return s
}

// Под замком таблицы. Нулевой id означает свободное состояние.
func (t *Table) nextID() uint32 {
	t.serial++
	if t.serial == 0 {
		t.serial++
	}
	return t.serial
}

func (t *Table) Observe(peer int, p []byte, now time.Time, rules []Rule, sequence bool) Decision {
	return t.observe(peer, p, now, rules, sequence, false)
}

// ObserveSharedTCP применим только к параллельным соединениям XLD1
// одного пира. Явное правило Bulk распределяет поток с самого начала.
// Только эвристика, способная сработать в середине окна, оставляет поток
// на пути Normal.
func (t *Table) ObserveSharedTCP(peer int, p []byte, now time.Time, rules []Rule) Decision {
	return t.observe(peer, p, now, rules, false, true)
}

func (t *Table) observe(peer int, p []byte, now time.Time, rules []Rule, sequence, explicit bool) Decision {
	if len(p) < 28 || p[0]>>4 != 4 || p[6]&63 != 0 || p[7] != 0 || p[9] != 1 && p[9] != 6 && p[9] != 17 {
		return Decision{}
	}
	off := int(p[0]&15) * 4
	if off < 20 || off+8 > len(p) || p[9] == 6 && off+20 > len(p) {
		return Decision{}
	}
	be := binary.BigEndian
	k := key{peer, be.Uint32(p[12:]), be.Uint32(p[16:]), be.Uint16(p[off:]), be.Uint16(p[off+2:]), p[9]}
	if k.proto == 1 {
		// Оба направления echo используют один идентификатор. Не принимаем
		// тип и контрольную сумму ICMP за порты.
		k.x, k.y = 0, 0
		if p[off] == 0 || p[off] == 8 {
			k.x = be.Uint16(p[off+4:])
			k.y = k.x
		}
	}
	side := 0
	if k.a > k.b || k.a == k.b && k.x > k.y {
		k.a, k.b = k.b, k.a
		k.x, k.y = k.y, k.x
		side = 1
	}
	ms := now.UnixMilli()
	t.mu.Lock()
	defer t.mu.Unlock()
	if ms >= t.sweep {
		for k, v := range t.flows {
			if ms-v.last > 30000 {
				delete(t.flows, k)
			}
		}
		t.sweep = ms + 5000
	}
	f := t.flows[k]
	if f == nil {
		if len(t.flows) >= 16384 {
			return Decision{}
		}
		if t.flows == nil {
			t.flows = make(map[key]*flow)
		}
		f = new(flow)
		t.flows[k] = f
	}
	// Встречный ACK мог попасть под замок раньше сегмента,
	// хотя его метка времени новее. Это всё тот же поток.
	ms = max(ms, f.last)
	if f.id == 0 || ms-f.last > 5000 || k.proto == 6 && p[off+13]&0x12 == 2 {
		*f = flow{id: t.nextID(), first: ms, window: ms}
	}
	f.last = ms
	a, b := &f.side[side], &f.side[1-side]
	gap := ms - a.at
	a.at = ms
	a.packets++
	a.bytes += uint64(len(p))
	if len(p) >= 1100 {
		a.large++
	}
	if k.proto == 6 {
		w := be.Uint16(p[off+14:])
		if a.window > 0 && w > a.window {
			a.growth = true
		}
		a.window = w
	}
	// У класса пакета и класса потока разные сроки жизни. ACK загрузки
	// обходит очередь, не отменяет Bulk и не расходует номер кадра 07.
	class := f.classify(k, a, b, p, off, ms, gap)
	for _, r := range rules {
		if r.Protocol == k.proto && (r.Port == k.x || r.Port == k.y) {
			class, f.class = r.Class, r.Class
			sequence = sequence || explicit
			break
		}
	}
	// Встречный ACK может первым обнаружить Bulk. Запоминаем переход
	// отдельно для каждого направления, до первого сегмента данных.
	transition := class == Bulk && a.normalTCP
	if k.proto == 6 && class != Fast {
		a.normalTCP = class == Normal
	}
	if sequence && class == Bulk {
		// В кадре 07 seq начинается с единицы. Пока ещё не закончились
		// номера, выделяем новый поток для следующего участка.
		if f.seq == ^uint32(0) {
			f.id, f.seq = t.nextID(), 0
		}
		f.seq++
		return Decision{Class: class, Flow: f.id, Seq: f.seq}
	}
	return Decision{Class: class, Flow: f.id, transition: transition}
}
