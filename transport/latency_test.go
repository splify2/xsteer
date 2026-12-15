package transport

import (
	"sync/atomic"
	"testing"
	"time"

	cc "github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
)

func TestFlightGuard(t *testing.T) {
	var g flightGuard
	now := monotime.Now()
	// При 200 Мбит/с в пути за 40 мс один миллион байт.
	feed := func(ms int, flight cc.ByteCount) {
		for range 21 {
			g.ack(now, 40*time.Millisecond, time.Duration(ms)*time.Millisecond, 25000, flight)
			now = now.Add(time.Millisecond)
		}
	}
	feed(40, 2000000)
	if g.limit != 0 {
		t.Fatal("ограничение без очереди", g.limit)
	}
	for i := range 10 {
		f := g.limit
		if f == 0 {
			f = 2000000
		}
		feed(int(f/25000), f)
		if i == 0 && g.limit != 0 {
			t.Fatal("реакция на один выброс")
		}
	}
	if g.limit < 1000000 || g.limit > 1125000 {
		t.Fatal("окно", g.limit)
	}
	prev := g.limit
	feed(40, prev)
	feed(40, prev)
	if g.limit <= prev {
		t.Fatal("нет роста")
	}
	now = now.Add(time.Second)
	feed(40, 100000)
	if g.limit != 0 {
		t.Fatal("устаревшее ограничение")
	}
}
func TestLocalDatagramLoss(t *testing.T) {
	var loss atomic.Uint32
	var s lossSample
	now := monotime.Now()
	s.update(now, 50, 1, &loss)
	s.update(now.Add(time.Second), 49, 0, &loss)
	if loss.Load() != 10 {
		t.Fatal(loss.Load())
	}
	s.update(now.Add(2*time.Second), 99, 0, &loss)
	if loss.Load() != 0 {
		t.Fatal(loss.Load())
	}
}

type testClockRTT struct{ cc.RTTStatsProvider }

func (testClockRTT) MinRTT() time.Duration { return 39 * time.Millisecond }

type testSender struct {
	cc.CongestionControlEx
	deadline monotime.Time
}

func (s testSender) TimeUntilSend(cc.ByteCount) monotime.Time                                    { return s.deadline }
func (s testSender) HasPacingBudget(now monotime.Time) bool                                      { return now >= s.deadline }
func (testSender) OnPacketSent(monotime.Time, cc.ByteCount, cc.PacketNumber, cc.ByteCount, bool) {}

func TestBurstBudget(t *testing.T) {
	now := monotime.Now().Add(time.Second)
	parent := &testSender{}
	s := delaySender{CongestionControlEx: parent, rtt: testClockRTT{}}
	s.guard.limit = 40000 // 1 МБ/с
	for i := range 2 {
		if !s.HasPacingBudget(now) {
			t.Fatal("кредит меньше 1,5 мс")
		}
		s.OnPacketSent(now, 0, cc.PacketNumber(i), 1000, true)
	}
	due := now.Add(500 * time.Microsecond)
	if s.HasPacingBudget(now) || s.TimeUntilSend(0) != due || !s.HasPacingBudget(due) {
		t.Fatal("не учтено превышение кредита")
	}
	parent.deadline = now.Add(time.Millisecond)
	if s.HasPacingBudget(due) || s.TimeUntilSend(0) != parent.deadline {
		t.Fatal("нарушен темп исходного регулятора")
	}
	s.guard.limit = 0
	parent.deadline = now
	if !s.HasPacingBudget(now) || s.TimeUntilSend(0) != now {
		t.Fatal("ограничение без нагрузки")
	}
}

func (testClockRTT) LatestRTT() time.Duration                                               { return 49 * time.Millisecond }
func (testSender) OnPacketAcked(cc.PacketNumber, cc.ByteCount, cc.ByteCount, monotime.Time) {}

func TestStripingGrace(t *testing.T) {
	var c conn
	TuneTun(&c)
	s := delaySender{
		CongestionControlEx: testSender{},
		enabled:             &c.tun, warmUntil: &c.warmUntil, rtt: testClockRTT{},
	}
	s.guard.limit = 64000
	before := monotime.Now()
	StartStriping(&c)
	due := monotime.Time(c.warmUntil.Load())
	if due < before.Add(400*time.Millisecond) || due > monotime.Now().Add(400*time.Millisecond) {
		t.Fatal("длительность разгона", due.Sub(before))
	}
	s.OnPacketAcked(1, 1500, 100000, due.Add(-time.Millisecond))
	if s.guard.limit != 0 || !s.guard.start.IsZero() {
		t.Fatal("сохранился предел до разделения потока")
	}
	for i := range 25 {
		s.OnPacketAcked(cc.PacketNumber(i+2), 1500, 100000, due.Add(time.Duration(i)*time.Millisecond))
	}
	if s.guard.limit == 0 || s.guard.limit >= 100000 {
		t.Fatal("регулятор не вернулся после разгона", s.guard.limit)
	}
}
