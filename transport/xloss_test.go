package transport

import (
	"sync/atomic"
	"testing"
	"time"

	cc "github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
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
	now = now.Add(3 * time.Second)
	m.adjust(now, base, 80000, true, 31)
	if m.window != 0 {
		t.Fatal("нет опережающего ACK")
	}
	m.observeRTT(now, base/2)
	m.adjust(now, base/2, 80000, true, 31)
	if m.window == 0 {
		t.Fatal("перестановка")
	}
	w := m.window
	m.adjust(now.Add(time.Second/10), base+10*time.Millisecond, 80000, true, 31)
	if m.window >= w || m.window == 0 {
		t.Fatal("нет реакции на очередь")
	}
	m.sent = m.window
	m.adjust(now.Add(time.Second/5), base, 80000, true, 31)
	if m.window >= w || m.window <= w*7/8 {
		t.Fatal("после разгрузки нужен плавный рост", m.window)
	}
	m.adjust(now.Add(3*time.Second/10), base, 80000, true, 250)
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
	c.bulkUntil.Store(int64(monotime.Now().Add(-time.Second)))
	if c.BulkLoss() != 0 {
		t.Fatal("устаревшая оценка")
	}
}

type sampleSender struct{ testSender }

func (sampleSender) OnCongestionEventEx(cc.ByteCount, monotime.Time, []cc.AckedPacketInfo, []cc.LostPacketInfo) {
}

func TestXLossIndependentEvents(t *testing.T) {
	var c conn
	c.wide.Store(true)
	c.tun.Store(true)
	s := delaySender{CongestionControlEx: sampleSender{}, path: &c, enabled: &c.tun, loss: &c.loss}
	start := monotime.Now()
	feed := func(offset time.Duration, acked, lost int) {
		s.OnCongestionEventEx(100000, start.Add(offset), make([]cc.AckedPacketInfo, acked), make([]cc.LostPacketInfo, lost))
	}
	feed(0, 100, 30)
	feed(100*time.Microsecond, 5, 1)
	feed(200*time.Microsecond, 5, 1)
	feed(time.Second, 100, 0)
	if c.loss.Load() < 3 || c.BulkLoss() != 0 {
		t.Fatal("один всплеск не должен включать защиту")
	}
	feed(1100*time.Millisecond, 99, 1)
	feed(1200*time.Millisecond, 99, 1)
	if c.bulkUntil.Load() != 0 {
		t.Fatal("раннее включение")
	}
	feed(1300*time.Millisecond, 99, 1)
	until := start.Add(4300 * time.Millisecond)
	if monotime.Time(c.bulkUntil.Load()) != until {
		t.Fatal("нет защиты до конца интервала")
	}
	feed(2*time.Second, 700, 0)
	feed(3*time.Second, 1000, 0)
	if c.loss.Load() != 0 || monotime.Time(c.bulkUntil.Load()) != until {
		t.Fatal("чистый интервал изменил срок защиты")
	}
	feed(3100*time.Millisecond, 1200, 1)
	feed(3200*time.Millisecond, 100, 1)
	feed(3300*time.Millisecond, 100, 1)
	if monotime.Time(c.bulkUntil.Load()) != until {
		t.Fatal("продление ниже порога")
	}
}

func TestXLossReordering(t *testing.T) {
	for _, early := range []bool{false, true} {
		var c conn
		c.tun.Store(true)
		c.wide.Store(true)
		s := delaySender{CongestionControlEx: sampleSender{}, path: &c, enabled: &c.tun, loss: &c.loss}
		s.model.base = 80 * time.Millisecond
		start := monotime.Now()
		if early {
			s.model.observeRTT(start, 40*time.Millisecond)
		}
		for i := range 2 {
			s.OnCongestionEventEx(100000, start.Add(time.Duration(i)*time.Millisecond), make([]cc.AckedPacketInfo, 48), make([]cc.LostPacketInfo, 2))
		}
		if (c.bulkUntil.Load() != 0) != early {
			t.Fatalf("два события, 40‰, опережение %v", early)
		}
	}
}

func TestXLossFlightGuard(t *testing.T) {
	start := monotime.Now()
	for _, tight := range []bool{false, true} {
		g := flightGuard{tight: tight}
		for i := range 21 {
			g.ack(start.Add(time.Duration(i)*time.Millisecond), 40*time.Millisecond, 60*time.Millisecond, 25000, 1500000)
		}
		want := cc.ByteCount(1500000 * 7 / 8)
		if tight {
			want = 1500000 * 3 / 4
		}
		if g.limit != want {
			t.Fatal(tight, g.limit, want)
		}
	}
}
