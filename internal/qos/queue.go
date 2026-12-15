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
const MaxPacket = 2048

type Packet struct {
	flow       uint32
	buf        [wire.HdrRoom + MaxPacket + wire.Tag]byte
	n          int
	Class      Class
	ACK        bool
	transition bool
	budget     *byteQueue
	Datagram   bool
	at         time.Time
}

// Record даёт писателю место под заголовки и тег до вызова Release.
func (p *Packet) Record() ([]byte, int) { return p.buf[:], p.n }

func (p *Packet) Data() []byte { return p.buf[wire.HdrRoom : wire.HdrRoom+p.n] }
func (p *Packet) Release() {
	if p.budget != nil {
		p.budget.release(int64(p.n))
		p.budget = nil
	}
	pool.Put(p)
}

var pool = sync.Pool{New: func() any { return new(Packet) }}

type Queue struct {
	lanes            [3]chan *Packet
	acks             chan *Packet
	aqm              [3]sojourn
	bytes            [3]*byteQueue
	streamTCP        func() bool
	urgent, ordinary int
	pending          *Packet
	firstBulk        *Packet
	normalEnd        int
	blockedUntil     atomic.Int64
}

func NewQueue() *Queue {
	return &Queue{
		acks: make(chan *Packet, 1024),
		lanes: [3]chan *Packet{
			Normal: make(chan *Packet, 1024),
			Fast:   make(chan *Packet, 32),
			Bulk:   make(chan *Packet, 2048),
		},
	}
}
func (q *Queue) Push(b []byte, d Decision) bool {
	return q.push(nil, b, d)
}

// PushSingle применяется только у клиента с одним путём. Когда QUIC
// ждёт подтверждений, притормаживаем чтение TUN вместо сброса всей
// следующей серии TCP. Ограничиваем паузу сроком срочного пакета.
func (q *Queue) PushSingle(ctx context.Context, b []byte, d Decision) bool {
	return q.push(ctx, b, d)
}

func (q *Queue) push(single context.Context, b []byte, d Decision) bool {
	if len(b) == 0 || len(b) > MaxPacket-9 {
		return false
	}
	p := pool.Get().(*Packet)
	p.flow = d.Flow
	p.Class = d.Class
	p.Datagram = false
	p.transition = d.transition
	p.ACK = d.Class == Fast && PureACK(b)
	lane := q.lanes[d.Class]
	if p.ACK {
		lane = q.acks
	}
	p.at = time.Now()
	buf := p.buf[wire.HdrRoom:]
	pos := 0
	if d.Seq != 0 {
		buf[0] = Ordered
		binary.BigEndian.PutUint32(buf[1:], d.Flow)
		binary.BigEndian.PutUint32(buf[5:], d.Seq)
		pos = 9
	}
	p.n = pos + copy(buf[pos:], b)
	tcp := len(b) >= 20 && b[9] == 6
	if budget := q.bytes[d.Class]; budget != nil && !(tcp && q.streamTCP != nil && q.streamTCP()) {
		if !budget.admit(p, single, tcp) {
			p.Release()
			return false
		}
		p.budget = budget
	}
	select {
	case lane <- p:
		return true
	default:
	}
	if d.Class != Fast && len(b) >= 20 && b[0]>>4 == 4 && b[9] == 6 {
		if single != nil {
			select {
			case lane <- p:
				return true
			case <-single.Done():
			case <-time.After(40 * time.Millisecond):
			}
		} else if p.at.UnixMilli() >= q.blockedUntil.Load() {
			// На хабе или при нескольких путях зависший сокет не должен
			// надолго задерживать чтение TUN для других соединений.
			select {
			case lane <- p:
				return true
			case <-time.After(10 * time.Millisecond):
				q.blockedUntil.Store(time.Now().UnixMilli() + 10)
			}
		}
	}
	p.Release()
	return false
}

func (q *Queue) pop(ctx context.Context) *Packet {
	p := q.take(ctx)
	if p != nil && p.transition {
		// При переходе TCP из Normal в Bulk чередование 4:1 может
		// вынести новый сегмент вперёд сотен старых. Дочитываем только
		// уже накопленный хвост. Новые Normal не продлевают ожидание.
		p.transition = false
		q.firstBulk = p
		q.normalEnd = q.ordinary + len(q.lanes[Normal])
		if q.pending != nil {
			q.normalEnd++
		}
		p = q.drainNormal()
	}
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

// Единственный читатель, q.ordinary включает и пакеты внутри пачек.
func (q *Queue) drainNormal() *Packet {
	if q.ordinary < q.normalEnd {
		if q.pending != nil {
			p := q.pending
			q.pending = nil
			return p
		}
		return <-q.lanes[Normal]
	}
	p := q.firstBulk
	q.firstBulk = nil
	return p
}

func (q *Queue) take(ctx context.Context) *Packet {
	if q.urgent < 8 {
		select {
		case p := <-q.lanes[Fast]:
			return p
		default:
		}
		select {
		case p := <-q.acks:
			return p
		default:
		}
	}
	if q.firstBulk != nil {
		return q.drainNormal()
	}
	if q.pending != nil && (q.pending.Class == Bulk || q.ordinary < 4 || len(q.lanes[Bulk]) == 0) {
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
	case p := <-q.acks:
		return p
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
	var burst Burst
	for ctx.Err() == nil {
		p := q.pop(ctx)
		if p == nil {
			break
		}
		start := time.Now()
		c.Measure(Wait, p.at, start)
		// В потоке одна повторная передача TCP легко превышает 40 мс.
		// Дадим данным пережить её. Для кумулятивных ACK после серии
		// уже есть более свежие подтверждения.
		ttl := 150 * time.Millisecond
		if p.ACK {
			ttl = 40 * time.Millisecond
		}
		if p.Class == Fast && start.Sub(p.at) > ttl ||
			(p.Class == Bulk || p.budget != nil) && q.aqm[p.Class].reject(p, start, len(q.lanes[p.Class])) ||
			p.budget != nil && !p.TCP() && p.Data()[0] != Ordered && start.Sub(p.at) > 100*time.Millisecond {
			p.Release()
			drop()
			continue
		}
		e := send(p)
		end := time.Now()
		c.Measure(Write, start, end)
		if p.Datagram {
			c.Measure(Datagram, p.at, end)
		} else {
			c.Measure(Stream, p.at, end)
		}
		p.Release()
		burst.Yield()
		if e != nil {
			return e
		}
	}
	return ctx.Err()
}

// Нумерованные 07 проверяются отдельно до сборки пачки.
func (p *Packet) TCP() bool {
	b := p.Data()
	return len(b) >= 20 && b[0]>>4 == 4 && b[9] == 6
}

// StreamRecord вызывается единственным писателем внутри Run. Одиночный
// пакет можно запечатать прямо в его буфере. В пачку идут лишь готовые
// пакеты того же класса, без ожидания и без нарушения чередования очередей.
// У старого клиента C нумерованные кадры распознаются только вне пачки.
func (q *Queue) StreamRecord(first *Packet, scratch []byte, batch bool) (row []byte, n, packets, payload int) {
	row, n, packets, payload = first.buf[:], first.n, 1, first.n
	k := first.Class
	if !batch || k == Fast && !first.ACK || first.n == 0 || first.Data()[0] == Ordered || len(scratch) < wire.HdrRoom+wire.MaxRecord {
		return
	}
	lane := q.lanes[k]
	if first.ACK {
		lane = q.acks
	}
	dst := scratch[wire.HdrRoom:]
	used := wire.BatchHdr + 2 + first.n
	for packets < wire.BatchFramesMax && used+2+MaxPacket <= wire.MaxPlain-wire.ChannelHeader &&
		len(lane) > 0 && len(q.lanes[Fast]) == 0 && (first.ACK || len(q.acks) == 0) {
		if first.ACK && q.urgent >= 8 && (len(q.lanes[Normal]) > 0 || len(q.lanes[Bulk]) > 0) {
			break
		}
		if q.pending != nil || k == Bulk && len(q.lanes[Normal]) > 0 {
			break
		}
		if k == Normal && q.ordinary >= 4 {
			if q.firstBulk != nil && q.ordinary >= q.normalEnd || q.firstBulk == nil && len(q.lanes[Bulk]) > 0 {
				break
			}
		}
		// В очередь только добавляют. Единственный читатель видит
		// минимум один элемент после проверки len(lane).
		p := <-lane
		// Состав путей может измениться между двумя Push. Проверяем
		// каждый кадр, чтобы 07 не попал в пачку, а UDP сохранил DATAGRAM.
		if p.Data()[0] == Ordered || k == Normal && first.TCP() != p.TCP() {
			q.pending = p
			break
		}
		if packets == 1 {
			dst[0] = wire.CtlBatch
			binary.BigEndian.PutUint16(dst[1:], uint16(first.n))
			copy(dst[3:], first.Data())
		}
		binary.BigEndian.PutUint16(dst[used:], uint16(p.n))
		used += 2 + copy(dst[used+2:], p.Data())
		payload += p.n
		packets++
		if first.ACK {
			q.urgent++
		}
		if k == Normal {
			q.ordinary++
		}
		p.Release()
		row, n = scratch, used
	}
	return
}

// NextOrdered отдаёт только готовое продолжение серии кадров 07.
// Вызывает тот же писатель, что и StreamRecord.
func (q *Queue) NextOrdered() *Packet {
	if q.pending != nil || len(q.lanes[Bulk]) == 0 || len(q.lanes[Fast]) > 0 || len(q.acks) > 0 || len(q.lanes[Normal]) > 0 {
		return nil
	}
	p := <-q.lanes[Bulk]
	if p.Data()[0] != Ordered {
		q.pending = p
		return nil
	}
	return p
}
