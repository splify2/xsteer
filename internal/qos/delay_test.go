package qos

import (
	"context"
	"encoding/binary"
	"testing"
	"testing/synctest"
	"time"

	"github.com/splify2/xsteer/csum"
	"github.com/splify2/xsteer/wire"
)

func TestQueueDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c Counters
		var table Table
		q := NewQueue()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		q.Push(packet(1400, 6, false), Decision{Class: Bulk})
		time.Sleep(7 * time.Millisecond)
		q.Run(ctx, &c, func(p *Packet) error {
			time.Sleep(5 * time.Millisecond)
			cancel()
			return nil
		}, func() { t.Fatal("сброс") })
		now := time.Now()
		if got := c.Delays(now); got.Wait != 7000 || got.Write != 5000 || got.Stream != 12000 {
			t.Fatal(got)
		}
		for range 2 {
			if got := table.Snapshot(now, &c).QueueUS; got != 12000 {
				t.Fatal(got)
			}
		}
		c.Measure(Datagram, now.Add(-15*time.Millisecond), now)
		c.Measure(Device, now.Add(-time.Millisecond), now)
		if got := table.Snapshot(now, &c).QueueUS; got != 15000 {
			t.Fatal(got)
		}
		now = now.Add(3 * time.Second)
		if got := table.Snapshot(now, &c).QueueUS; got != 0 {
			t.Fatal("устаревший пик", got)
		}
		c.Measure(Device, now.Add(-time.Millisecond), now)
		c.Measure(Device, now.Add(-4*time.Second), now.Add(-3*time.Second))
		if got := table.Snapshot(now, &c).QueueUS; got != 1000 {
			t.Fatal("опоздавший писатель", got)
		}
	})
}

func TestSojourn(t *testing.T) {
	for _, test := range []struct {
		proto              byte
		ordered, ecn, drop bool
	}{{17, false, false, true}, {17, true, false, false}, {6, false, false, false}, {6, true, true, false}, {17, false, true, false}} {
		var s sojourn
		q := NewQueue()
		d := Decision{Class: Bulk}
		if test.ordered {
			d.Flow, d.Seq = 1, 1
		}
		b := packet(1200, test.proto, false)
		b[1] = 0xb8
		if test.ecn {
			b[1] |= 2
		}
		q.Push(b, d)
		p := q.pop(t.Context())
		at := p.at.Add(10 * time.Millisecond)
		if s.reject(p, at, 5) || s.reject(p, at.Add(99*time.Millisecond), 5) {
			t.Fatal("краткий всплеск")
		}
		if s.reject(p, at.Add(100*time.Millisecond), 5) != test.drop {
			t.Fatal(test)
		}
		h := p.Data()
		if test.ordered {
			if h[0] != Ordered || binary.BigEndian.Uint32(h[5:]) != 1 {
				t.Fatal("кадр 07")
			}
			h = h[9:]
		}
		if test.ecn && (h[1] != 0xbb || csum.Of(h[:20]) != 0) {
			t.Fatal("ECN", h[:20])
		}
		if s.reject(p, at.Add(time.Second), 0) || !s.next.IsZero() {
			t.Fatal("пустая очередь")
		}
		p.Release()
	}
}

func TestACKBatchYieldsToGameAndBulk(t *testing.T) {
	q := NewQueue()
	b := packet(52, 6, false)
	b[32], b[33] = 0x80, 16
	for range 100 {
		if !q.Push(b, Decision{Class: Fast}) {
			t.Fatal("сброс ACK")
		}
	}
	q.Push(packet(1400, 6, true), Decision{Class: Bulk})
	q.Push(packet(90, 17, true), Decision{Class: Fast})
	first := q.pop(t.Context())
	if first.Class != Fast || first.ACK {
		t.Fatal("игра ждёт подтверждений")
	}
	first.Release()
	p := q.pop(t.Context())
	_, _, n, _ := q.StreamRecord(p, make([]byte, wire.HdrRoom+wire.MaxRecord), true)
	if !p.ACK || n != 7 {
		t.Fatal(n)
	}
	p.Release()
	p = q.pop(t.Context())
	defer p.Release()
	if p.Class != Bulk {
		t.Fatal("остановка загрузки")
	}
}

func TestFastStreamExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c Counters
		q := NewQueue()
		d := Decision{Class: Fast}
		ack := packet(40, 6, false)
		ack[32], ack[33] = 0x50, 0x10
		q.Push(packet(120, 17, false), d)
		time.Sleep(100 * time.Millisecond)
		q.Push(packet(128, 17, false), d)
		q.Push(ack, d)
		time.Sleep(60 * time.Millisecond)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		sent, dropped := 0, 0
		finish := func() {
			if sent+dropped == 3 {
				cancel()
			}
		}
		q.Run(ctx, &c, func(p *Packet) error {
			if len(p.Data()) != 128 {
				t.Fatalf("просроченный пакет %d", len(p.Data()))
			}
			sent++
			finish()
			return nil
		}, func() { dropped++; finish() })
		if sent != 1 || dropped != 2 {
			t.Fatal("потеря срочных данных после одного RTT", sent, dropped)
		}
	})
}

// Обратный ACK первым отмечает Bulk. При следующем сегменте данных
// очередь Normal ещё занята, и приоритет 4:1 нарушил бы порядок TCP.
func TestTCPBulkTransition(t *testing.T) {
	var table Table
	q := NewQueue()
	start := time.Unix(1000, 0)
	data := packet(1400, 6, false)
	data[32], data[33] = 0x50, 0x10
	for i := range 1600 {
		d := table.Observe(0, data, start.Add(time.Duration(i)*time.Millisecond), nil, false)
		if i >= 1580 {
			data[50] = byte(i - 1580)
			if !q.Push(data, d) {
				t.Fatal(i)
			}
		}
	}
	ack := packet(40, 6, true)
	ack[32], ack[33] = 0x50, 0x10
	at := start.Add(2500 * time.Millisecond)
	if d := table.Observe(0, ack, at, nil, false); d.Class != Fast || d.transition {
		t.Fatal(d)
	}
	for i := 20; i < 28; i++ {
		data[50] = byte(i)
		d := table.Observe(0, data, at, nil, false)
		if d.Class != Bulk || d.transition != (i == 20) || !q.Push(data, d) {
			t.Fatal(i, d)
		}
	}
	for i := range 21 {
		if i == 6 {
			q.Push(packet(120, 17, false), Decision{Class: Fast})
			urgent := q.pop(t.Context())
			if urgent.Class != Fast {
				t.Fatal("задержан Fast")
			}
			urgent.Release()
			q.Push(packet(1300, 6, false), Decision{})
		}
		p := q.pop(t.Context())
		if int(p.Data()[50]) != i {
			t.Fatalf("сегмент %d вместо %d", p.Data()[50], i)
		}
		p.Release()
	}
	// После перехода чередование очередей возобновляется.
	p := q.pop(t.Context())
	defer p.Release()
	if p.Class != Normal {
		t.Fatal(p.Class)
	}
}
