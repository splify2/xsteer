package qos

import (
	"encoding/binary"
	"math/bits"
	"time"
)

const (
	Repair  = 8
	maxData = 1091
)

type Encoder struct {
	group        uint32
	index, count byte
	size         uint16
	longest      int
	xor          [maxData]byte
}

// Первый оригинал уходит сразу. Размер группы меняется только на границе.
func (e *Encoder) Send(b []byte, loss uint32, send func([]byte)) {
	if len(b) > maxData || loss == 0 && e.index == 0 {
		send(b)
		return
	}
	if e.index == 0 {
		e.group++
		e.count = 4
		if loss >= 20 {
			e.count = 3
		}
		if loss >= 50 {
			e.count = 2
		}
	}
	var buf [1100]byte
	buf[0] = Repair
	binary.BigEndian.PutUint32(buf[1:], e.group)
	buf[5], buf[6] = e.index, e.count
	binary.BigEndian.PutUint16(buf[7:], uint16(len(b)))
	copy(buf[9:], b)
	send(buf[:9+len(b)])
	for i, v := range b {
		e.xor[i] ^= v
	}
	e.size ^= uint16(len(b))
	e.longest = max(e.longest, len(b))
	e.index++
	if e.index == e.count {
		buf[5] = e.count
		binary.BigEndian.PutUint16(buf[7:], e.size)
		copy(buf[9:], e.xor[:e.longest])
		send(buf[:9+e.longest])
		clear(e.xor[:e.longest])
		e.longest = 0
		e.index = 0
		e.size = 0
	}
}

type group struct {
	id                    uint32
	mask, count, original byte
	size                  uint16
	at                    time.Time
	parity                bool
	xor                   [maxData]byte
}
type Decoder struct{ slots [16]group }

func (d *Decoder) Receive(b []byte, now time.Time, c *Counters, deliver func([]byte)) bool {
	if len(b) < 10 || len(b) > 1100 || b[0] != Repair {
		return false
	}
	id := binary.BigEndian.Uint32(b[1:])
	index, k, n := b[5], b[6], binary.BigEndian.Uint16(b[7:])
	data := b[9:]
	if k < 2 || k > 4 || index > k || index < k && (int(n) != len(data) || data[0]>>4 != 4) {
		return false
	}
	g := &d.slots[id%16]
	if g.count == 0 || g.id != id {
		if g.count != 0 && int32(id-g.id) < 0 {
			return false
		}
		g.account(c)
		*g = group{id: id, count: k, at: now}
	}
	if g.count != k {
		return false
	}
	if index == k {
		if g.parity {
			return false
		}
		g.parity = true
	} else {
		g.original |= 1 << index
		if g.mask&(1<<index) != 0 {
			return false
		}
		g.mask |= 1 << index
	}
	for i, v := range data {
		g.xor[i] ^= v
	}
	g.size ^= n
	if index != k {
		deliver(data)
	}
	if g.parity && bits.OnesCount8(g.mask) == int(k)-1 && g.size >= 20 && g.size <= maxData && g.xor[0]>>4 == 4 && binary.BigEndian.Uint16(g.xor[2:]) == g.size && now.Sub(g.at) <= 40*time.Millisecond {
		g.mask = (1 << k) - 1
		deliver(g.xor[:g.size])
	}
	return true
}

// Запоздавший оригинал после восстановления не является потерей.
// Подводим итоги при вытеснении группы из окна или закрытии пути.
func (g *group) account(c *Counters) {
	if g.count == 0 {
		return
	}
	before := int(g.count) - bits.OnesCount8(g.original)
	after := int(g.count) - bits.OnesCount8(g.mask)
	if before > 0 {
		c.Before.Add(uint64(before))
		c.Recovered.Add(uint64(before - after))
	}
}
func (d *Decoder) Flush(c *Counters) {
	for i := range d.slots {
		d.slots[i].account(c)
		d.slots[i] = group{}
	}
}
