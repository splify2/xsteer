package qos

import (
	"context"
	"encoding/binary"
	"sync"
	"time"
)

const Ordered = 0x07

type Packet struct {
	buf   [2048]byte
	n     int
	Class Class
	at    time.Time
}

func (p *Packet) Data() []byte { return p.buf[:p.n] }
func (p *Packet) Release()     { pool.Put(p) }

var pool = sync.Pool{New: func() any { return new(Packet) }}

type Queue struct {
	lanes            [3]chan *Packet
	urgent, ordinary int
}

func NewQueue() *Queue {
	return &Queue{lanes: [3]chan *Packet{make(chan *Packet, 128), make(chan *Packet, 32), make(chan *Packet, 512)}}
}
func (q *Queue) Push(b []byte, d Decision) bool {
	if len(b) > 2039 {
		return false
	}
	p := pool.Get().(*Packet)
	p.Class = d.Class
	p.at = time.Now()
	pos := 0
	if d.Seq != 0 {
		p.buf[0] = Ordered
		binary.BigEndian.PutUint32(p.buf[1:], d.Flow)
		binary.BigEndian.PutUint32(p.buf[5:], d.Seq)
		pos = 9
	}
	p.n = pos + copy(p.buf[pos:], b)
	select {
	case q.lanes[d.Class] <- p:
		return true
	default:
		p.Release()
		return false
	}
}
func (q *Queue) pop(ctx context.Context) *Packet {
	p := q.take(ctx)
	if p != nil {
		if p.Class == Fast {
			q.urgent++
		} else {
			q.urgent = 0
			if p.Class == Bulk {
				q.ordinary = 0
			} else {
				q.ordinary++
			}
		}
	}
	return p
}
func (q *Queue) take(ctx context.Context) *Packet {
	if q.urgent < 8 {
		select {
		case p := <-q.lanes[Fast]:
			return p
		default:
		}
	}
	if q.ordinary < 4 {
		select {
		case p := <-q.lanes[Normal]:
			return p
		default:
		}
	}
	select {
	case p := <-q.lanes[Bulk]:
		return p
	default:
	}
	select {
	case p := <-q.lanes[Normal]:
		return p
	default:
	}
	select {
	case <-ctx.Done():
		return nil
	case p := <-q.lanes[Fast]:
		return p
	case p := <-q.lanes[Normal]:
		return p
	case p := <-q.lanes[Bulk]:
		return p
	}
}

// Run выполняется единственным писателем. Верхняя граница серии — восемь
// срочных пакетов подряд при наличии работы других классов.
func (q *Queue) Run(ctx context.Context, c *Counters, send func(*Packet) error, drop func()) error {
	for ctx.Err() == nil {
		p := q.pop(ctx)
		if p == nil {
			break
		}
		if p.Class == Fast {
			age := time.Since(p.at)
			c.Delay.Store(uint64(age.Microseconds()))
			if age > 40*time.Millisecond {
				p.Release()
				drop()
				continue
			}
		}
		e := send(p)
		p.Release()
		if e != nil {
			return e
		}
	}
	return ctx.Err()
}
