// Package xlink измеряет доставку по подтверждениям соседнего конца xtun.
// Размер окна не зависит от числа пакетов. Скорости в кбит/с, задержки в мкс.
package xlink

import (
	"container/list"
	"encoding/binary"
	"fmt"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/splify2/xsteer/internal/qos"
)

const (
	Unknown = iota
	Plateau
	Congestion
	Endpoint
)
const (
	ReportSize = 72
	ReportOp   = 7
	ReplyOp    = 8
	ProbeOp    = 9
	BurstOp    = 10
	DoneOp     = 11
	RelayOp    = 12
	ReadyOp    = 13
	PingOp     = 14
)

type Capacity struct{ CPU, Uplink, Limit, Busy uint32 }
type Report struct {
	Connection int       `json:"-"` // из рукопожатия, не из тела отчёта
	Switch     *Switch   `json:"switch,omitempty"`
	Delivery   Delivery  `json:"delivery,omitzero"`
	Classes    qos.Stats `json:"classes"`
	Received   uint64
	Capacity
	Rate, RTT, Loss, Bottleneck, Class, Confidence, Shelf, Action, Result, EntryIP, Port, Transport uint32
}

var be = binary.BigEndian

func (r Report) Snapshot() Report {
	if r.Switch != nil {
		event := *r.Switch
		r.Switch = &event
	}
	return r
}

func (r Report) Encode() []byte {
	b := be.AppendUint64(make([]byte, 0, ReportSize), r.Received)
	for _, v := range [...]uint32{r.CPU, r.Uplink, r.Limit, r.Busy, r.Rate, r.RTT, r.Loss, r.Bottleneck, r.Class, r.Confidence, r.Shelf, r.Action, r.Result, r.EntryIP, r.Port, r.Transport} {
		b = be.AppendUint32(b, v)
	}
	return b
}
func Decode(b []byte) (r Report, ok bool) {
	if len(b) != ReportSize {
		return
	}
	r.Received = be.Uint64(b)
	for i, v := range [...]*uint32{&r.CPU, &r.Uplink, &r.Limit, &r.Busy, &r.Rate, &r.RTT, &r.Loss, &r.Bottleneck, &r.Class, &r.Confidence, &r.Shelf, &r.Action, &r.Result, &r.EntryIP, &r.Port, &r.Transport} {
		*v = be.Uint32(b[8+i*4:])
	}
	return r, r.Class <= Endpoint && r.Confidence <= 100 && r.Loss <= 1000 && r.Port <= 65535 && r.Transport <= 2 && r.Action <= 3
}
func (c Capacity) Available() uint32 {
	up := c.Uplink
	if c.Limit > 0 {
		up = c.Limit
	}
	if up <= c.Busy {
		return 0
	}
	return min(c.CPU, up-c.Busy)
}

type Sample struct{ Rate, RTT, Loss uint32 }
type Detector struct {
	history                                                     baseline
	last                                                        time.Time
	delay, loss                                                 streak
	reason                                                      Reason
	window                                                      [6]Sample
	n                                                           int
	base, streak, flatWindows, misses, class, confidence, shelf uint32
	Candidate                                                   bool
}

func (d *Detector) Push(s Sample, a, b Capacity) (uint32, uint32, uint32) {
	return d.PushAt(time.Now(), s, a, b)
}
func (d *Detector) PushAt(now time.Time, s Sample, a, b Capacity) (uint32, uint32, uint32) {
	d.observe(now, s, a, b)
	d.window[d.n%len(d.window)] = s
	d.n++
	lo, hi, delay, lost := uint32(math.MaxUint32), uint32(0), uint32(0), 0
	for _, p := range d.window {
		lo = min(lo, p.Rate)
		hi = max(hi, p.Rate)
		delay = max(delay, p.RTT)
		if p.Loss > 0 {
			lost++
		}
	}
	d.Candidate = false
	next, confidence := uint32(Unknown), uint32(0)
	if lo >= 256 && s.RTT != 0 {
		flat := uint64(hi)*100 <= uint64(lo)*112
		base := d.base
		if base == 0 {
			// xdown собирает шесть отсчётов за доли секунды. Короткую
			// базу используем только для полки, не для переезда.
			base = s.RTT
			for _, p := range d.window {
				if p.RTT != 0 {
					base = min(base, p.RTT)
				}
			}
		}
		calm := uint64(delay) <= uint64(base)+uint64(max(5000, base/5))
		switch {
		case saturated(a, s.Rate) || saturated(b, s.Rate):
			next, confidence = Endpoint, 90
		case occupied(a) || occupied(b):
		case d.reason != "":
			next, confidence = Congestion, 90
			if d.loss.confirmed(now) && d.delay.confirmed(now) {
				confidence = 95
			}
		case flat && calm:
			d.Candidate = true
			if uint64(min(a.Available(), b.Available())) >= uint64(hi)*2 && lost >= 2 {
				next, confidence = Plateau, 80
				if lost >= 4 {
					confidence = 95
				}
			}
		}
	}
	if d.Candidate {
		d.flatWindows++
	} else {
		d.flatWindows = 0
	}
	d.Candidate = d.flatWindows >= 2
	if next == Plateau {
		d.streak++
	} else {
		d.streak = 0
	}
	if next == Plateau && d.streak < 2 {
		next = Unknown
	}
	if next != Unknown {
		d.class, d.confidence, d.misses = next, confidence, 0
		d.shelf = 0
		if next == Plateau {
			d.shelf = lo + (hi-lo)/2
		}
	} else if d.misses++; d.misses >= 3 || d.class == Congestion && (s.Rate < 256 || occupied(a) || occupied(b)) {
		d.class, d.confidence, d.shelf = 0, 0, 0
	} else {
		d.confidence /= 2
	}
	return d.class, d.confidence, d.shelf
}

type Counters struct {
	RTT               uint32
	Sent, Lost, Acked uint64
	Estimate          uint32
}
type Meter struct {
	Detector
	at            time.Time
	last          Counters
	ack, received uint64
	peak, age     uint32
	Outgoing      uint32
}

// NewEpoch сохраняет историю качества пути при смене ключей.
// Новые абсолютные счётчики нельзя вычитать из прежних.
func NewEpoch(now time.Time, detector Detector) Meter {
	return Meter{Detector: detector, at: now}
}

func (m *Meter) Measure(now time.Time, ack, received uint64, c Counters) Report {
	r := Report{Received: received}
	m.Outgoing = 0
	ms := now.Sub(m.at).Milliseconds()
	if ms > 6000 || ms <= 0 || ack < m.ack || received < m.received {
		m.Detector = Detector{}
		m.peak, m.age = 0, 0
	}
	if !m.at.IsZero() && ms > 0 && ms <= 6000 && ack >= m.ack && received >= m.received {
		m.Outgoing = uint32(min(uint64(math.MaxUint32), (ack-m.ack)*8/uint64(ms)))
		r.Rate = uint32(min(uint64(math.MaxUint32), max(ack-m.ack, received-m.received)*8/uint64(ms)))
		if c.Sent > m.last.Sent && c.Lost > m.last.Lost {
			r.Loss = uint32(min(uint64(1000), max(uint64(1), (c.Lost-m.last.Lost)*1000/(c.Sent-m.last.Sent))))
		}
	}
	m.at, m.ack, m.received, m.last = now, ack, received, c
	r.RTT = c.RTT
	m.age++
	if m.age > 150 || r.Rate > m.peak {
		m.peak, m.age = r.Rate, 0
	}
	r.Bottleneck = m.peak
	if c.Estimate > 0 {
		r.Bottleneck = c.Estimate
	}
	return r
}

// Book учитывает только локальные наблюдения и хранит последнюю сводку по ключу.
type Book struct {
	mu           sync.Mutex
	entries      map[ID]*list.Element
	order        list.List
	active       *list.Element
	sum, traffic uint64
	latest       time.Time
	peak         uint32
	at           time.Time
}
type ID struct {
	Key  [32]byte
	Conn int
}
type entry struct {
	id            ID
	rate, traffic uint32
	events        []Switch
	at            time.Time
	report        Report
}

func (b *Book) Update(now time.Time, id ID, rate uint32, peer Report) (peak, busy uint32) {
	return b.UpdateTraffic(now, id, rate, rate, peer)
}

// В пик аплинка входит только фактическая отправка. Для исключения
// чужой нагрузки учитываем также загрузку в обратном направлении.
func (b *Book) UpdateTraffic(now time.Time, id ID, rate, traffic uint32, peer Report) (peak, busy uint32) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.entries == nil {
		b.entries = make(map[ID]*list.Element)
	}
	// Отчёты разных соединений могут прийти под блокировку в обратном
	// порядке. В очереди храним ровно одну запись на соединение.
	if now.Before(b.latest) {
		now = b.latest
	}
	b.latest = now
	for b.active != nil {
		e := b.active.Value.(*entry)
		if now.Sub(e.at) < 6*time.Second {
			break
		}
		b.sum -= uint64(e.rate)
		b.traffic -= uint64(e.traffic)
		e.rate, e.traffic = 0, 0
		b.active = b.active.Next()
	}
	for front := b.order.Front(); front != nil; front = b.order.Front() {
		e := front.Value.(*entry)
		if now.Sub(e.at) <= 5*time.Minute {
			break
		}
		delete(b.entries, e.id)
		b.order.Remove(front)
	}
	item := b.entries[id]
	if item == nil {
		item = b.order.PushBack(&entry{id: id})
		b.entries[id] = item
	} else {
		if b.active == item {
			b.active = item.Next()
		}
		b.order.MoveToBack(item)
	}
	if b.active == nil {
		b.active = item
	}
	e := item.Value.(*entry)
	b.sum = b.sum - uint64(e.rate) + uint64(rate)
	b.traffic -= uint64(e.traffic)
	busy = uint32(min(b.traffic, uint64(math.MaxUint32)))
	b.traffic += uint64(traffic)
	e.rate, e.traffic, e.at, e.report = rate, traffic, now, peer
	if v := peer.Switch; v != nil && (len(e.events) == 0 || *v != e.events[len(e.events)-1]) {
		e.events = append(e.events, *v)
		if len(e.events) > 12 {
			e.events = e.events[1:]
		}
	}
	total := uint32(min(b.sum, uint64(math.MaxUint32)))
	if total > b.peak || now.Sub(b.at) > 5*time.Minute {
		b.peak, b.at = total, now
	}
	return b.peak, busy
}

func (b *Book) History() map[ID][]Switch {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make(map[ID][]Switch)
	now := time.Now()
	for id, item := range b.entries {
		e := item.Value.(*entry)
		if len(e.events) > 0 && now.Sub(e.at) < 5*time.Minute {
			out[id] = slices.Clone(e.events)
		}
	}
	return out
}
func (b *Book) Snapshot() map[ID]Report {
	return b.Recent(5 * time.Minute)
}
func (b *Book) Recent(age time.Duration) map[ID]Report {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make(map[ID]Report, len(b.entries))
	now := time.Now()
	for k, item := range b.entries {
		e := item.Value.(*entry)
		if now.Sub(e.at) < age {
			out[k] = e.report.Snapshot()
		}
	}
	return out
}
func Describe(r Report, peer Capacity) string {
	var text string
	switch r.Class {
	case Plateau:
		text = fmt.Sprintf("Скорость упирается в ~%.1f Мбит/с, обе стороны могут ~%.1f. Похоже на ограничение пути (%d%%).", float64(r.Shelf)/1000, float64(min(r.Available(), peer.Available()))/1000, r.Confidence)
	case Endpoint:
		text = "Предел конечной точки. Проверьте процессор, лимит и занятость аплинка."
	case Congestion:
		text = "Признаки перегрузки пути."
	default:
		text = "Недостаточно данных об ограничении пути."
	}
	if r.Action != 0 {
		if r.Class == Unknown && r.Shelf != 0 {
			text = fmt.Sprintf("Прежняя полка ~%.1f Мбит/с.", float64(r.Shelf)/1000)
		}
		text += fmt.Sprintf(" %s, %s, проба %.1f Мбит/с, сейчас %.1f Мбит/с.", [...]string{"", "Смена прямого пути", "Через входную ноду", "Возврат на основной путь"}[r.Action], [...]string{"", "TCP", "QUIC"}[r.Transport], float64(r.Result)/1000, float64(r.Rate)/1000)
	}
	return text
}
func (m *Meter) Last() time.Time { return m.at }

// DecodeReport у операции 7 допускает подтверждение каталога после xp_encode.
func DecodeReport(p []byte) (Report, uint64, bool) {
	var serial uint64
	if len(p) == ReportSize+8 {
		serial = be.Uint64(p[ReportSize:])
		p = p[:ReportSize]
	}
	r, ok := Decode(p)
	return r, serial, ok
}
