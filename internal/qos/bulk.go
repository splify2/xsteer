package qos

import (
	"encoding/binary"
	"math/bits"
	"time"
)

// Систематический код с тремя проверками. Включаем длину во все суммы,
// чтобы восстанавливать и сегменты разного размера, и обёртку 07.
const (
	BulkRepair = 0x0b
	maxBulk    = 1200 + 9
	maxGroup   = 15
)

func BulkGroup(loss uint32) byte {
	switch {
	case loss >= 20:
		return 8
	case loss >= 3:
		return maxGroup
	default:
		return 0
	}
}

// GF(256), примитивный полином x^8+x^4+x^3+x^2+1.
var product [256][256]byte
var inverse [256]byte

func init() {
	for i := 1; i < 256; i++ {
		for j := 1; j < 256; j++ {
			var v byte
			for x, y := byte(i), j; y != 0; y >>= 1 {
				if y&1 != 0 {
					v ^= x
				}
				if x&128 != 0 {
					x = x<<1 ^ 0x1d
				} else {
					x <<= 1
				}
			}
			product[i][j] = v
			if v == 1 {
				inverse[i] = byte(j)
			}
		}
	}
}

type checks [3][2 + maxBulk]byte

func (s *checks) add(index byte, data []byte) {
	mul := &product[index+1]
	square := &product[mul[index+1]]
	for i, b := range data {
		s[0][i] ^= b
		s[1][i] ^= mul[b]
		s[2][i] ^= square[b]
	}
}

type BulkEncoder struct {
	row      [maxBulk + 9]byte
	id       uint32
	index, k byte
	size     int
	checks
}

func (e *BulkEncoder) Abort() { e.index, e.size = 0, 0; e.checks = checks{} }

// Оригиналы передаются сразу. Успех относится только к оригиналу.
// После отказа не восстанавливаем из будущих проверок пакет,
// который вызывающий код уже перенаправит в поток.
func (e *BulkEncoder) Send(b []byte, loss uint32, send func([]byte) bool) bool {
	if len(b) > maxBulk {
		return send(b)
	}
	if e.index == 0 {
		e.k = BulkGroup(loss)
		if e.k == 0 {
			return send(b)
		}
		e.id++
	}
	row := e.row[:]
	row[0] = BulkRepair
	binary.BigEndian.PutUint32(row[1:], e.id)
	row[5], row[6] = e.index, e.k
	binary.BigEndian.PutUint16(row[7:], uint16(len(b)))
	n := 9 + copy(row[9:], b)
	if !send(row[:n]) {
		e.Abort()
		return false
	}
	e.add(e.index, row[7:n])
	e.size = max(e.size, n)
	e.index++
	if e.index == e.k {
		for i := range e.checks {
			row[5] = e.k + byte(i)
			copy(row[7:e.size], e.checks[i][:])
			send(row[:e.size])
		}
		e.Abort()
	}
	return true
}

type bulkGroup struct {
	id             uint32
	original, mask uint16
	k, parity      byte
	checks
}

func (g *bulkGroup) account(c *Counters) {
	if g.k == 0 {
		return
	}
	// Не считаем неотправленный хвост незаконченной группы потерей.
	n := int(g.k)
	if g.parity == 0 {
		n = bits.Len16(g.original)
	}
	c.Before.Add(uint64(n - bits.OnesCount16(g.original)))
	c.Recovered.Add(uint64(bits.OnesCount16(g.mask &^ g.original)))
}

type ahead struct {
	data  []byte
	until time.Time
	id    uint32
}

type BulkDecoder struct {
	latest uint32
	early  []ahead
	slots  [64]bulkGroup
	// При дыре придерживаем только хвост одной группы, до первой
	// возможности восстановления. Никакого ожидания между группами.
	pending  [maxGroup][]byte
	group    uint32
	deadline time.Time
}

func (d *BulkDecoder) Deadline() time.Time {
	if len(d.early) > 0 && (d.deadline.IsZero() || d.early[0].until.Before(d.deadline)) {
		return d.early[0].until
	}
	return d.deadline
}

func (d *BulkDecoder) Expire(now time.Time, c *Counters, emit func([]byte)) {
	if !now.Before(d.deadline) {
		d.Drain(emit)
	}
	d.advance(now, c, emit)
}

func (d *BulkDecoder) advance(now time.Time, c *Counters, emit func([]byte)) {
	left := d.early[:0]
	for _, a := range d.early {
		if int32(a.id-d.latest) > 0 && now.Before(a.until) {
			left = append(left, a)
			continue
		}
		d.decode(a.data, now, c, emit)
	}
	clear(d.early[len(left):])
	d.early = left
}
func (d *BulkDecoder) Drain(emit func([]byte)) {
	if d.deadline.IsZero() {
		return
	}
	for i, p := range d.pending {
		if p != nil {
			emit(p)
			d.pending[i] = nil
		}
	}
	d.deadline = time.Time{}
}
func (d *BulkDecoder) Flush(c *Counters) {
	for i := range d.slots {
		d.slots[i].account(c)
	}
	*d = BulkDecoder{}
}

func bulkData(data []byte) []byte {
	if len(data) < 2 {
		return nil
	}
	n := int(binary.BigEndian.Uint16(data))
	if n < 20 || n > len(data)-2 {
		return nil
	}
	b := data[2 : 2+n]
	ip := b
	if ip[0] == Ordered {
		ip = ip[9:]
	}
	if len(ip) < 20 || len(ip) > 1200 || ip[0]>>4 != 4 || int(binary.BigEndian.Uint16(ip[2:])) != len(ip) {
		return nil
	}
	return b
}

func (d *BulkDecoder) Receive(b []byte, now time.Time, c *Counters, emit func([]byte)) bool {
	if len(b) < 29 || len(b) > 9+maxBulk || b[0] != BulkRepair {
		return false
	}
	id := binary.BigEndian.Uint32(b[1:])
	idx, k := b[5], b[6]
	data := b[7:]
	if k != 8 && k != maxGroup || idx > k+2 || idx < k && len(bulkData(data)) != len(data)-2 {
		return false
	}
	// Изредка один пакет обгоняет сразу десятки групп. Дожидаемся
	// начала его собственной группы, не придерживая текущие данные.
	if jump := int32(id - d.latest); jump > 1 && jump < 64 && len(d.early) < 64 {
		d.early = append(d.early, ahead{b, now.Add(50 * time.Millisecond), id})
		return true
	}
	ok := d.decode(b, now, c, emit)
	d.advance(now, c, emit)
	return ok
}

func (d *BulkDecoder) decode(b []byte, now time.Time, c *Counters, emit func([]byte)) bool {
	id := binary.BigEndian.Uint32(b[1:])
	idx, k := b[5], b[6]
	data := b[7:]
	if int32(id-d.latest) > 0 {
		d.latest = id
	}
	g := &d.slots[id%uint32(len(d.slots))]
	if g.k == 0 || g.id != id {
		if g.k != 0 && int32(id-g.id) < 0 {
			return false
		}
		g.account(c)
		*g = bulkGroup{id: id, k: k}
	}
	if g.k != k {
		return false
	}
	if !d.deadline.IsZero() && (d.group != id || !now.Before(d.deadline)) {
		d.Drain(emit)
	}
	if idx < k {
		bit := uint16(1) << idx
		if g.original&bit != 0 {
			return false
		}
		g.original |= bit
		if g.mask&bit != 0 {
			return true
		} // запоздалый оригинал после восстановления
		g.add(idx, data)
		g.mask |= bit
		if g.mask&(bit-1) == bit-1 && d.deadline.IsZero() {
			emit(data[2:])
		} else {
			if d.deadline.IsZero() {
				d.group = id
				d.deadline = now.Add(35 * time.Millisecond)
			}
			d.pending[idx] = data[2:]
		}
	} else {
		which := idx - k
		if g.parity&(1<<which) != 0 {
			return false
		}
		g.parity |= 1 << which
		sum := &g.checks[which]
		for i, v := range data {
			sum[i] ^= v
		}
	}
	missing := (uint16(1)<<k - 1) &^ g.mask
	if missing != 0 && bits.OnesCount16(missing) <= bits.OnesCount8(g.parity) {
		if !g.repair(missing, func(i int, v []byte) {
			if d.deadline.IsZero() {
				emit(v)
			} else {
				d.pending[i] = v
			}
		}) {
			return false
		}
		missing = 0
	}
	if missing == 0 || g.parity == 7 || (g.mask+1)&g.mask == 0 {
		d.Drain(emit)
	}
	return true
}

// Для пропущенных индексов решаем систему с коэффициентами
// 1, x, x², где x = индекс + 1. Любые две строки тоже независимы.
// Меняем только полученные проверки, каждая строка имеет свой буфер.
func (g *bulkGroup) repair(missing uint16, emit func(int, []byte)) bool {
	n := bits.OnesCount16(missing)
	var cols [3]int
	var rows [3]*[maxBulk + 2]byte
	var a [3][3]byte
	par := g.parity
	for i, mask := 0, missing; i < n; i++ {
		cols[i] = bits.TrailingZeros16(mask)
		mask &= mask - 1
		row := bits.TrailingZeros8(par)
		par &= par - 1
		rows[i] = &g.checks[row]
	}
	par = g.parity
	for i := range n {
		r := bits.TrailingZeros8(par)
		par &= par - 1
		for j := range n {
			x := byte(cols[j] + 1)
			a[i][j] = [3]byte{1, x, product[x][x]}[r]
		}
	}
	for i := range n {
		// Ведущие миноры ненулевые для различных x от 1 до k.
		if a[i][i] == 0 {
			return false
		}
		if a[i][i] != 1 {
			scale := &product[inverse[a[i][i]]]
			for j := i; j < n; j++ {
				a[i][j] = scale[a[i][j]]
			}
			for j, b := range rows[i] {
				rows[i][j] = scale[b]
			}
		}
		for h := range n {
			if i == h || a[h][i] == 0 {
				continue
			}
			mul := &product[a[h][i]]
			for j := i; j < n; j++ {
				a[h][j] ^= mul[a[i][j]]
			}
			for j, b := range rows[i] {
				rows[h][j] ^= mul[b]
			}
		}
	}
	for i := range n {
		if bulkData(rows[i][:]) == nil {
			return false
		}
	}
	g.mask |= missing
	for i := range n {
		emit(cols[i], bulkData(rows[i][:]))
	}
	return true
}
func (e *BulkEncoder) Idle() bool { return e.index == 0 }
