package transport

import (
	"slices"
	"sync/atomic"
	"time"

	cc "github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
)

func (c *conn) EnableXLoss() { c.q.EnableDatagramWindow(); c.wide.Store(true) }
func (c *conn) DatagramACK(ack bool) {
	if ack {
		c.ackRun.Add(1)
	} else if c.ackRun.Load() != 0 {
		c.ackRun.Store(0)
	}
}
func (c *conn) BulkLoss() uint32 {
	until := monotime.Time(c.bulkUntil.Load())
	if until.IsZero() || monotime.Now() >= until {
		return 0
	}
	return max(3, c.loss.Load())
}

func (c *conn) DatagramBDP() int64 { return c.bdp.Load() }

// Обновляется из обратной связи QUIC. К очередям публикуется только
// оценка объёма подтверждённых байтов за базовое время оборота.
func (c *conn) SetDatagramLoss(loss uint32) { c.pathLoss.Store(loss) }

type deliveryModel struct {
	window, sent         cc.ByteCount
	congested            bool
	round, early, normal monotime.Time
	low, previous        time.Duration
	start, last          monotime.Time
	delivered            cc.ByteCount
	samples              [17]time.Duration
	count                int
	base                 time.Duration
}

func (m *deliveryModel) ack(at monotime.Time, n cc.ByteCount, base time.Duration, bdp *atomic.Int64) {
	dt := at.Sub(m.start)
	if m.start.IsZero() || dt > max(4*base, time.Second) {
		m.start, m.delivered = at, 0
		bdp.Store(0)
		return
	}
	m.delivered += n
	if dt >= max(base, 20*time.Millisecond) && base > 0 {
		v := int64(m.delivered) * base.Microseconds() / dt.Microseconds()
		if prev := bdp.Load(); prev > v {
			v += (prev - v) * 3 / 4
		}
		bdp.Store(v)
		m.start, m.delivered = at, 0
	}
}

// При перестановке пакет иногда обгоняет очередь и даже фиксированную
// задержку netem. Одиночный короткий RTT не должен зажать окно на весь
// срок соединения. Несколько номеров в одном ACK дают одну выборку.
func (m *deliveryModel) observeRTT(at monotime.Time, rtt time.Duration) {
	if m.last == at || rtt <= 0 || rtt == m.previous {
		return
	}
	// При большом числе опережающих ACK выборка смещена: QUIC
	// измеряет RTT по наибольшему подтверждённому номеру. Отсекаем
	// короткие наблюдения, пока обычная задержка всё ещё встречается.
	if rtt >= m.base*3/4 {
		m.normal = at
	} else {
		m.early = at
		if at.Sub(m.normal) < 3*time.Second {
			return
		}
	}
	m.last = at
	m.previous = rtt
	m.samples[m.count] = rtt
	m.count++
	if m.count == len(m.samples) {
		slices.Sort(m.samples[:])
		mid := m.samples[len(m.samples)/2]
		if m.base == 0 || mid < m.base {
			m.base = mid
		}
		m.count = 0
	}
}

func (m *deliveryModel) reordered(at monotime.Time) bool {
	return !m.early.IsZero() && at.Sub(m.early) < 3*time.Second
}

func (m *deliveryModel) baseRTT(minimum time.Duration) time.Duration {
	if m.base > 0 {
		return m.base
	}
	return minimum
}

func (m *deliveryModel) tolerate(s lossSample, permille uint32, burst int) bool {
	if permille >= 50 || burst >= 16 {
		return false
	}
	total := s.acked + s.lost
	return total < 64 || 100*s.lost < 8*total
}

// Если подтверждение обогнало обычный путь, порог в три номера
// может записать в потери весь ещё летящий пакетный поезд. Сравниваем
// этот сигнал с реальными пропусками, измеренными приёмником.
func (m *deliveryModel) adjust(now monotime.Time, rtt time.Duration, prior cc.ByteCount, high bool, measured uint32) {
	base := m.base
	if base < 5*time.Millisecond || base > time.Second {
		return
	}
	reordered := m.reordered(now)
	if m.window == 0 {
		if !reordered || !high || measured > 100 {
			return
		}
		m.window = max(96000, prior)
		m.congested = false
		m.round, m.low, m.sent = now, 0, 0
		return
	}
	if rtt >= base && (m.low == 0 || rtt < m.low) {
		m.low = rtt
	}
	elapsed := now.Sub(m.round)
	if elapsed < base {
		return
	}
	if !reordered && !high || elapsed > max(5*base, time.Second) || measured > 180 {
		m.window = 0
		return
	}
	switch {
	case measured > 100 || m.low > base+5*time.Millisecond:
		m.congested = true
		m.window = max(24000, m.window*7/8)
	case m.sent >= m.window*3/4 && m.low > 0 && m.low < base+2*time.Millisecond:
		// После первого перегруза прибавка 1/6 за RTT сразу отыгрывала
		// снижение на 1/8. Оставим очереди несколько RTT на разгрузку.
		step := m.window / 6
		if m.congested {
			step = m.window / 24
		}
		m.window = min(8<<20, m.window+max(4000, step))
	}
	m.round, m.low, m.sent = now, 0, 0
}
