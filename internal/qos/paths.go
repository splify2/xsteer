package qos

import (
	"sync/atomic"

	"github.com/splify2/xsteer/wire"
)

// Paths — снимок готовых соединений одного устройства в порядке их номеров.
// Первый прямой QUIC предпочтителен для xlossless, иначе берём первый TCP.
type Paths[T any] struct {
	items         [wire.ConnsMax]T
	n             int
	datagram      bool
	priorityUntil *atomic.Int64
}

func (p *Paths[T]) Add(item T, datagram bool, priorityUntil *atomic.Int64) {
	p.items[p.n] = item
	if p.n == 0 || datagram && !p.datagram {
		p.items[0], p.items[p.n] = item, p.items[0]
		p.datagram, p.priorityUntil = datagram, priorityUntil
	}
	p.n++
}

func (p *Paths[T]) Len() int { return p.n }

// Select вызывается после классификации. Только хаб нумерует bulk при
// согласованном расширении. Без номера весь поток идёт по одному пути.
func (p *Paths[T]) Select(d Decision, hash uint32, limit int, now int64) T {
	if p.n == 0 {
		var zero T
		return zero
	}
	if d.Class == Fast {
		p.priorityUntil.Store(now + 2000)
		return p.items[0]
	}
	first := 0
	if p.n > 1 && (p.priorityUntil.Load() > now || d.Class == Bulk && p.n > 2) {
		first = 1
	}
	width := p.n - first
	if d.Class == Bulk {
		if limit > 0 {
			width = min(width, limit)
		}
		if d.Seq != 0 {
			hash = d.Seq - 1
		}
	}
	return p.items[first+int(hash%uint32(width))]
}
