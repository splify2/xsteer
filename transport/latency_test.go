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
	feed := func(ms int, flight cc.ByteCount, samples int) {
		for range samples {
			g.ack(now, 40*time.Millisecond, time.Duration(ms)*time.Millisecond, 25000, flight)
			now = now.Add(time.Millisecond)
		}
	}
	feed(40, 2000000, 21)
	if g.limit != 0 {
		t.Fatal("ограничение без очереди", g.limit)
	}
	for i := range 12 {
		f := g.limit
		if f == 0 {
			f = 2000000
		}
		samples := 40
		if g.limit == 0 {
			samples = 20
		}
		feed(int(f/25000), f, samples)
		if i == 0 && g.limit != 0 {
			t.Fatal("реакция на один выброс")
		}
	}
	if g.limit < 1000000 || g.limit > 1125000 {
		t.Fatal("окно", g.limit)
	}
	prev := g.limit
	feed(40, prev, 40)
	feed(40, prev, 40)
	if g.limit <= prev {
		t.Fatal("нет роста")
	}
	now = now.Add(time.Second)
	feed(40, 100000, 40)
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
	s.guard.limit = 39000 // 1 МБ/с
	for i := range 3 {
		if !s.HasPacingBudget(now) {
			t.Fatal("кредит меньше 2,5 мс")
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

func TestFlightGuardWaitsForFeedback(t *testing.T) {
	var g flightGuard
	start := monotime.Now()
	for i := range 60 {
		g.ack(start.Add(time.Duration(i)*time.Millisecond), 40*time.Millisecond, 60*time.Millisecond, 25000, 1500000)
		if i >= 20 && g.limit != 1500000*7/8 {
			t.Fatalf("повторная коррекция через %d мс: %d", i-20, g.limit)
		}
	}
	g.ack(start.Add(60*time.Millisecond), 40*time.Millisecond, 60*time.Millisecond, 25000, 1500000)
	if g.limit >= 1500000*7/8 {
		t.Fatal("длительная очередь", g.limit)
	}
}

func TestFlightGuardGroupedACK(t *testing.T) {
	var g flightGuard
	start := monotime.Now()
	// Задержка линии 13 мс в каждую сторону. В обратном направлении
	// подтверждения приходят раз в 20 мс даже при пустой прямой очереди.
	ack := func(ms int) {
		g.ack(start.Add(time.Duration(ms)*time.Millisecond), 26*time.Millisecond, 40*time.Millisecond, 14000, 28000)
	}
	ack(0)
	ack(20)
	if g.limit == 0 {
		t.Fatal("однократная пауза отключила контроль очереди")
	}
	for i := 2; i <= 10; i++ {
		for range 4 {
			ack(i * 20)
		}
		if g.limit != 0 {
			t.Fatalf("группа %d зажала окно до %d", i, g.limit)
		}
	}
	for i := 201; i <= 220; i++ {
		ack(i)
	}
	if g.limit == 0 {
		t.Fatal("при непрерывных ACK контроль очереди не возобновился")
	}
}
