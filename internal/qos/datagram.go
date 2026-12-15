package qos

import (
	"context"
	"sync/atomic"
	"time"
)

// Оценка по подтверждённым байтам за один минимальный RTT. На старте
// разрешаем серию из 512 полных пакетов. Второй предел ограничивает
// память пула даже при заполнении короткими пакетами.
const (
	DatagramFloor   = 512 * (1200 + 9)
	DatagramCeiling = 4 << 20
	datagramSlots   = 4096
)

func DatagramBudget(bdp int64) int64 {
	// Второй BDP позволяет принять серию после сгруппированных ACK.
	return 2 * min(DatagramCeiling/2, max(DatagramFloor/2, bdp))
}

type byteQueue struct {
	wide         bool
	used         atomic.Int64
	blockedUntil atomic.Int64
	bdp          func() int64
	space        chan struct{}
}

func (q *byteQueue) reserve(n int64) bool {
	limit := DatagramBudget(q.bdp())
	for used := q.used.Load(); used+n <= limit; used = q.used.Load() {
		if q.used.CompareAndSwap(used, used+n) {
			return true
		}
	}
	return false
}

func (q *byteQueue) release(n int64) {
	q.used.Add(-n)
	select {
	case q.space <- struct{}{}:
	default:
	}
}

func (q *byteQueue) admit(p *Packet, ctx context.Context, tcp bool) bool {
	n := int64(p.n)
	if q.reserve(n) {
		return true
	}
	if !tcp || ctx == nil && p.at.UnixMilli() < q.blockedUntil.Load() {
		return false
	}
	shared := ctx == nil
	wait := 40 * time.Millisecond
	if shared {
		ctx = context.Background()
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		select {
		case <-q.space:
			if q.reserve(n) {
				return true
			}
		case <-timer.C:
			if shared {
				q.blockedUntil.Store(time.Now().UnixMilli() + 10)
			}
			return false
		case <-ctx.Done():
			return false
		}
	}
}

// Писатель вызывает SendDatagram синхронно. Вся очередь данных
// видна классификатору, приоритетам, измерению задержки и AQM.
func NewDatagramQueue(bdp func() int64, wide bool) *Queue {
	q := &Queue{acks: make(chan *Packet, 1024)}
	q.lanes[Fast] = make(chan *Packet, 32)
	for _, k := range []Class{Normal, Bulk} {
		q.lanes[k] = make(chan *Packet, datagramSlots)
		q.bytes[k] = &byteQueue{wide: wide, bdp: bdp, space: make(chan struct{}, 1)}
	}
	return q
}

// Один FIFO сохраняет порядок при смене носителя. На чистом пути
// для TCP действует обратное давление потока. Падение оценки BDP
// при ProbeRTT не должно приводить к сбросу целой серии сегментов.
// Уже учтённые пакеты возвращают свой бюджет независимо от режима.
func NewAdaptiveQueue(bdp func() int64, streamTCP func() bool) *Queue {
	q := NewDatagramQueue(bdp, true)
	q.streamTCP = streamTCP
	return q
}
