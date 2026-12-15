//go:build xtunbench

package hub

import (
	"math/rand/v2"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

func benchInt(t *testing.T, name string, fallback int) int {
	if s := os.Getenv(name); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			t.Fatal(name, s)
		}
		return n
	}
	return fallback
}

// Одна дисциплина для внешних UDP и для контроля на границе TUN.
// Джиттер меняется раз в 5 мс, порядок сохраняется. Обратная очередь
// группирует подтверждения. Полисер отбрасывает сверх лимита без ожидания.
type benchLink struct {
	next, change              time.Time
	propagation, buffer, peak time.Duration
	loss                      int
	jitter, delay, group      time.Duration
	rng                       *rand.Rand
	limit                     *rate.Limiter
	dropped                   atomic.Uint64
	mbps                      int
}

func newBenchLink(t *testing.T, reverse bool) *benchLink {
	l := &benchLink{
		propagation: time.Duration(benchInt(t, "XS_DELAY", 13)) * time.Millisecond,
		buffer:      time.Duration(benchInt(t, "XS_BUFFER", 0)) * time.Millisecond,
		loss:        benchInt(t, "XS_LOSS", 0),
		mbps:        benchInt(t, "XS_LINE_MBPS", 1000),
		rng:         rand.New(rand.NewPCG(1, 2)),
		jitter:      time.Duration(benchInt(t, "XS_JITTER_US", 0)) * time.Microsecond,
	}
	if l.loss > 100 {
		t.Fatal("XS_LOSS должен быть в пределах 0…100")
	}
	if l.mbps == 0 {
		t.Fatal("XS_LINE_MBPS должен быть положительным")
	}
	if reverse {
		l.group = time.Duration(benchInt(t, "XS_ACK_US", 0)) * time.Microsecond
	} else if mbps := benchInt(t, "XS_POLICE_MBPS", 0); mbps > 0 {
		l.limit = rate.NewLimiter(rate.Limit(mbps)*125000, benchInt(t, "XS_BURST_KB", 1024)*1024)
	}
	return l
}

func (l *benchLink) schedule(at time.Time, size int) (time.Time, bool) {
	if l.jitter > 0 && !at.Before(l.change) {
		l.change = at.Add(5 * time.Millisecond)
		l.delay = time.Duration(l.rng.Int64N(int64(l.jitter) + 1))
	}
	due := at.Add(l.propagation + l.delay)
	if l.loss > 0 && l.rng.IntN(100) < l.loss || l.buffer > 0 && l.next.Sub(due) > l.buffer {
		l.dropped.Add(1)
		return time.Time{}, false
	}
	l.peak = max(l.peak, l.next.Sub(due))
	if due.After(l.next) {
		l.next = due
	}
	l.next = l.next.Add(time.Duration(8000*size/l.mbps) * time.Nanosecond)
	if l.limit != nil && !l.limit.AllowN(l.next, size) {
		l.dropped.Add(1)
		return time.Time{}, false
	}
	if l.group > 0 {
		return l.next.Truncate(l.group).Add(l.group), true
	}
	return l.next, true
}

func TestBenchLink(t *testing.T) {
	start := time.Unix(1, 0)
	l := benchLink{mbps: 1000, group: time.Millisecond, limit: rate.NewLimiter(1e6, 2400)}
	a, ok := l.schedule(start, 1200)
	b, ok2 := l.schedule(start, 1200)
	if !ok || !ok2 || a != b {
		t.Fatal("нет агрегации ACK")
	}
	if _, ok := l.schedule(start, 1200); ok || l.dropped.Load() != 1 {
		t.Fatal("полисер не сработал")
	}
	if c, ok := l.schedule(start.Add(2*time.Millisecond), 1200); !ok || !c.After(b) {
		t.Fatal("скорость не восстановилась")
	}
}

func TestBenchLinkBuffer(t *testing.T) {
	t.Setenv("XS_DELAY", "20")
	t.Setenv("XS_LINE_MBPS", "200")
	t.Setenv("XS_BUFFER", "150")
	t.Setenv("XS_ACK_US", "0")
	t.Setenv("XS_JITTER_US", "0")
	t.Setenv("XS_LOSS", "0")
	link := newBenchLink(t, true)
	start := time.Unix(1, 0)
	for i := range 2501 {
		at, ok := link.schedule(start, 1500)
		if !ok || at.Sub(start) != 20*time.Millisecond+time.Duration(i+1)*60*time.Microsecond {
			t.Fatal("время выхода", i, at)
		}
	}
	if _, ok := link.schedule(start, 1500); ok || link.peak != 150*time.Millisecond {
		t.Fatal("переполнение", link.peak)
	}
	if _, ok := link.schedule(start.Add(time.Second), 1500); !ok {
		t.Fatal("очередь не освободилась")
	}
	link.loss = 100
	if _, ok := link.schedule(start.Add(time.Second), 1500); ok || link.dropped.Load() != 2 {
		t.Fatal("потери", link.dropped.Load())
	}
}

func TestBenchJitterKeepsOrder(t *testing.T) {
	t.Setenv("XS_DELAY", "13")
	t.Setenv("XS_LOSS", "0")
	t.Setenv("XS_BUFFER", "0")
	t.Setenv("XS_JITTER_US", "2000")
	t.Setenv("XS_LINE_MBPS", "500")
	t.Setenv("XS_ACK_US", "0")
	link := newBenchLink(t, true)
	start := time.Unix(1, 0)
	var prev time.Time
	var changed bool
	for i := range 1000 {
		now := start.Add(time.Duration(i) * 100 * time.Microsecond)
		at, ok := link.schedule(now, 1000)
		if !ok || !at.After(prev) || at.Sub(now) < 13*time.Millisecond || at.Sub(now) > 16*time.Millisecond {
			t.Fatalf("порядок пакета %d или задержка %v", i, at.Sub(now))
		}
		if i > 0 && at.Sub(prev) != 100*time.Microsecond {
			changed = true
		}
		prev = at
	}
	if !changed {
		t.Fatal("нет джиттера")
	}
}
