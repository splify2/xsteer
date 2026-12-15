package qos

import (
	"context"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"

	"github.com/splify2/xsteer/wire"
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
	pending          *Packet
	blockedUntil     atomic.Int64
}

func NewQueue() *Queue {
	return &Queue{lanes: [3]chan *Packet{make(chan *Packet, 1024), make(chan *Packet, 32), make(chan *Packet, 2048)}}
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
		// Писатель может не получить кванта на одном ядре до заполнения
		// очереди. Ждём только для TCP. Если сокет завис, следующие пакеты
		// не должны задерживать общего читателя TUN на каждом обращении.
		if d.Class != Fast && len(b) >= 20 && b[9] == 6 && p.at.UnixMilli() >= q.blockedUntil.Load() {
			select {
			case q.lanes[d.Class] <- p:
				return true
			case <-time.After(10 * time.Millisecond):
				q.blockedUntil.Store(time.Now().UnixMilli() + 10)
			}
		}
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
	if q.pending != nil {
		p := q.pending
		q.pending = nil
		return p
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

// TCP, включая короткие ACK, передаём потоком. Для них переполнение
// очереди DATAGRAM и обгон данных подтверждениями создают потери.
func (p *Packet) TCP() bool {
	return p.n >= 20 && p.buf[0]>>4 == 4 && p.buf[9] == 6
}

// Pack забирает только готовые кадры того же класса. Вызывает один
// писатель из Run. Возвращает размер записи, число пакетов и их байты.
func (q *Queue) Pack(dst []byte, first *Packet, batch bool) (size, count, total int) {
	class := first.Class
	if !batch || class == Fast || class == Normal && !first.TCP() || len(q.lanes[class]) == 0 {
		return copy(dst, first.Data()), 1, first.n
	}
	var packets [wire.BatchFramesMax]*Packet
	var frames [wire.BatchFramesMax][]byte
	packets[0], frames[0] = first, first.Data()
	count, total = 1, first.n
	for count < len(frames) && wire.BatchHdr+2*(count+1)+total+len(first.buf) <= wire.MaxPlain-wire.ChannelHeader {
		if len(q.lanes[Fast]) > 0 || class == Normal && q.ordinary >= 4 && len(q.lanes[Bulk]) > 0 ||
			class == Bulk && (len(q.lanes[Normal]) > 0 || q.pending != nil) {
			break
		}
		select {
		case p := <-q.lanes[class]:
			if class == Normal && !p.TCP() {
				q.pending = p
				break
			}
			if class == Normal {
				q.ordinary++
			}
			packets[count], frames[count] = p, p.Data()
			count++
			total += p.n
			continue
		default:
		}
		break
	}
	if count == 1 {
		return copy(dst, first.Data()), 1, first.n
	}
	size = wire.BatchBuild(dst, frames[:count])
	for _, p := range packets[1:count] {
		p.Release()
	}
	return
}
