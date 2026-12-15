package transport

import (
	"github.com/sagernet/quic-go/monotime"
	"sync/atomic"
	"testing"
	"time"
)

func TestDatagramModel(t *testing.T) {
	var m deliveryModel
	now := monotime.Now()
	base := 80 * time.Millisecond
	for i := range 50 {
		rtt := base + time.Duration(i%2)*time.Microsecond
		if i%6 == 0 {
			rtt /= 2
		}
		m.observeRTT(now, rtt)
		now = now.Add(time.Millisecond)
	}
	if m.base < base || m.base > base+time.Microsecond {
		t.Fatal(m.base)
	}
	m.adjust(now, base, 80000, 300, 31)
	if m.window != 0 {
		t.Fatal("нет опережающего ACK")
	}
	m.adjust(now, base/2, 80000, 300, 31)
	if m.window == 0 {
		t.Fatal("перестановка")
	}
	w := m.window
	m.adjust(now.Add(time.Second/10), base+10*time.Millisecond, 80000, 300, 31)
	if m.window >= w || m.window == 0 {
		t.Fatal("нет реакции на очередь")
	}
	m.adjust(now.Add(time.Second/5), base, 80000, 300, 250)
	if m.window != 0 {
		t.Fatal("перегрузка")
	}
	if !m.tolerate(lossSample{acked: 97, lost: 3}, 30, 2) || m.tolerate(lossSample{}, 50, 1) || m.tolerate(lossSample{}, 10, 16) {
		t.Fatal("порог потерь")
	}
	var bdp atomic.Int64
	m.ack(now, 0, base, &bdp)
	m.ack(now.Add(base), 1000000, base, &bdp)
	if bdp.Load() != 1000000 {
		t.Fatal(bdp.Load())
	}
	m.ack(now.Add(2*time.Second), 300, base, &bdp)
	if bdp.Load() != 0 {
		t.Fatal("устаревшая оценка")
	}
}

func TestBulkLossHold(t *testing.T) {
	var c conn
	c.loss.Store(0)
	if c.BulkLoss() != 0 {
		t.Fatal("FEC до потерь")
	}
	c.bulkUntil.Store(int64(monotime.Now().Add(time.Second)))
	if c.BulkLoss() != 3 {
		t.Fatal("нет защиты между выборками")
	}
	c.loss.Store(25)
	if c.BulkLoss() != 25 {
		t.Fatal("потеря измерения")
	}
	c.loss.Store(0)
	c.bulkUntil.Store(int64(monotime.Now().Add(-time.Second)))
	if c.BulkLoss() != 0 {
		t.Fatal("устаревшая оценка")
	}
}
