package qos

import (
	"context"
	"encoding/binary"
	"math/rand"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/splify2/xsteer/wire"
)

func packet(n int, proto byte, rev bool) []byte {
	p := make([]byte, n)
	p[0] = 0x45
	p[9] = proto
	p[12] = 10
	p[16] = 11
	p[21] = 15
	p[23] = 16
	binary.BigEndian.PutUint16(p[2:], uint16(n))
	if rev {
		p[12], p[16] = p[16], p[12]
		p[21], p[23] = p[23], p[21]
	}
	return p
}
func TestClassifier(t *testing.T) {
	var table Table
	start := time.Unix(1000, 0)
	var d Decision
	for i := range 40 {
		for _, rev := range []bool{false, true} {
			d = table.Observe(0, packet(128, 17, rev), start.Add(time.Duration(i)*20*time.Millisecond), nil, false)
		}
	}
	if d.Class != Fast {
		t.Fatal(d)
	}
	bulk := packet(1400, 6, false)
	for i := range 3000 {
		now := start.Add(time.Duration(i) * time.Millisecond)
		d = table.Observe(0, bulk, now, nil, true)
		if i < 2500 && d.Class != Normal {
			t.Fatal("ранняя классификация")
		}
	}
	if d.Class != Bulk || d.Seq != 500 {
		t.Fatal(d)
	}
	if s := table.Snapshot(start.Add(3*time.Second), &Counters{}); s.Fast != 1 || s.Bulk != 1 {
		t.Fatal(s)
	}
	rule, ok := ParseRule("tcp/16/xlossless")
	if !ok || table.Observe(0, bulk, start.Add(4*time.Second), []Rule{rule}, true).Class != Fast {
		t.Fatal("правило")
	}
	bulk[6] = 0x20
	if table.Observe(0, bulk, start, nil, false).Class != Normal {
		t.Fatal("фрагмент")
	}
}
func TestReorder(t *testing.T) {
	var r Reorder
	var got []byte
	emit := func(b []byte) { got = append(got, b[19]) }
	now := time.Now()
	for _, i := range []byte{2, 1, 4, 3, 3, 6} {
		b := make([]byte, 29)
		b[0] = Ordered
		b[4] = 1
		b[8] = i
		b[9] = 0x45
		b[28] = i
		r.Push(b, now, emit)
	}
	if !slices.Equal(got, []byte{1, 2, 3, 4}) {
		t.Fatal(got)
	}
	r.Tick(now.Add(50*time.Millisecond), emit)
	if !slices.Equal(got, []byte{1, 2, 3, 4, 6}) {
		t.Fatal(got)
	}
}
func TestOrderWrap(t *testing.T) {
	now := time.Now()
	var table Table
	b := packet(64, 17, false)
	rules := []Rule{{Protocol: 17, Port: 15, Class: Bulk}}
	first := table.Observe(0, b, now, rules, true)
	if first.Seq != 1 {
		t.Fatal(first)
	}
	for _, f := range table.flows {
		f.seq = ^uint32(0) - 1
	}
	last := table.Observe(0, b, now, rules, true)
	next := table.Observe(0, b, now, rules, true)
	if last.Seq != ^uint32(0) || next.Seq != 1 || next.Flow == last.Flow || next.Flow == 0 {
		t.Fatal(last, next)
	}
	// Предыдущая версия хаба повторно использует номер потока.
	var r Reorder
	n := 0
	emit := func([]byte) { n++ }
	ordered := append(make([]byte, 9), b...)
	ordered[0] = Ordered
	binary.BigEndian.PutUint32(ordered[1:], last.Flow)
	binary.BigEndian.PutUint32(ordered[5:], last.Seq)
	r.Push(ordered, now, emit)
	now = now.Add(40 * time.Millisecond)
	r.Tick(now, emit)
	binary.BigEndian.PutUint32(ordered[5:], 1)
	if !r.Push(ordered, now, emit) || n != 2 {
		t.Fatal(n)
	}
	binary.BigEndian.PutUint32(ordered[1:], next.Flow)
	if !r.Push(ordered, now, emit) || n != 3 {
		t.Fatal(n)
	}
}

func TestShare(t *testing.T) {
	q := NewQueue()
	for i := 0; i < 32; i++ {
		for _, k := range []Class{Fast, Normal, Bulk} {
			q.Push([]byte{1}, Decision{Class: k})
		}
	}
	for i := range 45 {
		p := q.pop(context.Background())
		if i == 8 && p.Class != Normal || i == 44 && p.Class != Bulk {
			t.Fatal(i, p.Class)
		}
		if p.Class == Fast {
			q.Push([]byte{1}, Decision{Class: Fast})
		}
		p.Release()
	}
}

type event struct {
	at   int
	data []byte
}

func TestLossModel(t *testing.T) {
	const count = 12000
	for _, loss := range []int{1, 3, 5, 10} {
		rng := rand.New(rand.NewSource(42))
		var enc Encoder
		var dec Decoder
		var counters Counters
		events := make([]event, 0, count*2)
		var before, after []int
		for i := range count {
			b := packet(100+i%7, 17, false)
			binary.BigEndian.PutUint32(b[28:], uint32(i))
			enc.Send(b, uint32(loss*10), func(data []byte) {
				delay := 5 + rng.Intn(11)
				if rng.Intn(100) < loss {
					return
				}
				events = append(events, event{i*10 + delay, slices.Clone(data)})
				if data[5] != data[6] {
					before = append(before, delay)
				}
			})
		}
		slices.SortStableFunc(events, func(a, b event) int { return a.at - b.at })
		seen := make([]bool, count)
		for _, e := range events {
			dec.Receive(e.data, time.UnixMilli(int64(e.at)), &counters, func(b []byte) {
				i := int(binary.BigEndian.Uint32(b[28:]))
				if i >= count || seen[i] || len(b) != 100+i%7 {
					t.Fatal("повтор или повреждение", i)
				}
				seen[i] = true
				after = append(after, e.at-10*i)
			})
		}
		dec.Flush(&counters)
		slices.Sort(before)
		slices.Sort(after)
		t.Logf("loss=%d%%: %.3f%% -> %.3f%% p95=%d -> %d ms p99=%d -> %d ms", loss, 100*float64(count-len(before))/count, 100*float64(count-len(after))/count, before[len(before)*95/100], after[len(after)*95/100], before[len(before)*99/100], after[len(after)*99/100])
		if len(after) <= len(before) || int(counters.Recovered.Load()) != len(after)-len(before) {
			t.Fatal(counters.Recovered.Load())
		}
	}
}
func TestGameModel(t *testing.T) {
	// Канал 100 Мбит/с, игра каждые 10 мс. Очередь загрузки всё время заполнена.
	for _, load := range []bool{false, true} {
		q := NewQueue()
		var samples []int
		now := 0
		if load {
			for range 100 {
				q.Push(make([]byte, 1400), Decision{Class: Bulk})
			}
		}
		for i := range 500 {
			at := i * 10000
			if load {
				for now < at {
					p := q.pop(t.Context())
					now += len(p.Data()) * 8 / 100
					q.Push(p.Data(), Decision{Class: Bulk})
					p.Release()
				}
			} else {
				now = at
			}
			q.Push(make([]byte, 100), Decision{Class: Fast})
			p := q.pop(t.Context())
			if p.Class != Fast {
				t.Fatal("задержка игры")
			}
			p.Release()
			now += 8
			samples = append(samples, now-at)
		}
		slices.Sort(samples)
		t.Logf("bulk=%v p95=%d us max=%d us", load, samples[475], samples[499])
		if samples[499] > 120 {
			t.Fatal("превышен бюджет")
		}
	}
}

func TestLateOriginal(t *testing.T) {
	var enc Encoder
	var dec Decoder
	var c Counters
	got := 0
	for i := range 4 {
		enc.Send(packet(56, 17, false), 10, func(data []byte) {
			dec.Receive(data, time.Unix(int64(i), 0), &c, func([]byte) { got++ })
		})
	}
	if got != 4 {
		t.Fatal(got)
	}
}

func TestPathSelection(t *testing.T) {
	var paths Paths[int]
	var until [4]atomic.Int64
	for id := range until {
		paths.Add(id, id == 2, &until[id])
	}
	if paths.Select(Decision{Class: Fast}, 3, 1, 100) != 2 {
		t.Fatal("срочный пакет должен идти через QUIC")
	}
	for i := range uint32(12) {
		if paths.Select(Decision{Class: Normal}, i, 0, 110) == 2 {
			t.Fatal("занят срочный путь")
		}
		got := paths.Select(Decision{Class: Bulk, Seq: i + 1}, 0, 2, 110)
		if got != []int{1, 0}[i%2] {
			t.Fatalf("путь %d, пакет %d", got, i)
		}
		if paths.Select(Decision{Class: Bulk}, 3, 0, 110) == 2 {
			t.Fatal("срочный путь достался bulk")
		}
	}
}

func TestBulkConcurrentACK(t *testing.T) {
	var table Table
	now := time.Now()
	rules := []Rule{{Protocol: 6, Port: 16, Class: Bulk}}
	d := table.Observe(0, packet(1400, 6, false), now, rules, true)
	table.Observe(0, packet(40, 6, true), now.Add(time.Millisecond), rules, false)
	next := table.Observe(0, packet(1400, 6, false), now, rules, true)
	if next.Flow != d.Flow || next.Seq != d.Seq+1 {
		t.Fatal(d, next)
	}
}

func TestReorderBurst(t *testing.T) {
	var r Reorder
	now := time.Now()
	next := uint32(2)
	emit := func(b []byte) {
		if got := binary.BigEndian.Uint32(b[16:]); got != next {
			t.Fatalf("%d вместо %d", got, next)
		}
		next += 2
	}
	for i := uint32(2000); i > 0; i -= 2 {
		b := make([]byte, 29)
		b[0], b[9] = Ordered, 0x45
		binary.BigEndian.PutUint32(b[5:], i)
		binary.BigEndian.PutUint32(b[25:], i)
		if !r.Push(b, now, emit) {
			t.Fatal(i)
		}
	}
	r.Tick(now.Add(40*time.Millisecond), emit)
	if next != 2002 || r.buffered != 0 {
		t.Fatal(next, r.buffered)
	}
}

func TestPackPreservesUDP(t *testing.T) {
	q := NewQueue()
	for _, proto := range []byte{6, 6, 17, 6} {
		if !q.Push(packet(1400, proto, false), Decision{}) {
			t.Fatal("очередь")
		}
	}
	first := q.pop(t.Context())
	var buf [wire.HdrRoom + wire.MaxRecord]byte
	row, n, count, total := q.StreamRecord(first, buf[:], true)
	first.Release()
	seen := 0
	if count != 2 || total != 2800 || !wire.BatchIter(row[wire.HdrRoom:wire.HdrRoom+n], func(b []byte) {
		if len(b) != 1400 || b[9] != 6 {
			t.Fatal("кадр")
		}
		seen++
	}) || seen != 2 {
		t.Fatal(n, count, total, seen)
	}
	for _, proto := range []byte{17, 6} {
		p := q.pop(t.Context())
		if p.Data()[9] != proto {
			t.Fatal(proto)
		}
		p.Release()
	}
}

func TestLateTCPSegmentOnce(t *testing.T) {
	var r Reorder
	now := time.Now()
	var seen []byte
	emit := func(b []byte) { seen = append(seen, b[39]) }
	send := func(seq uint32) bool {
		b := append(make([]byte, 9), packet(40, 6, false)...)
		b[0], b[48] = Ordered, byte(seq)
		binary.BigEndian.PutUint32(b[5:], seq)
		return r.Push(b, now, emit)
	}
	send(2)
	if at, _ := r.Deadline(); at.Sub(now) != 150*time.Millisecond {
		t.Fatal(at)
	}
	r.Tick(now.Add(50*time.Millisecond), emit)
	if len(seen) != 0 {
		t.Fatal("преждевременная выдача")
	}
	r.Tick(now.Add(200*time.Millisecond), emit)
	if send(2) || !send(1) || send(1) || !slices.Equal(seen, []byte{2, 1}) {
		t.Fatal(seen)
	}
}

func TestReorderDeadline(t *testing.T) {
	var r Reorder
	now := time.Now()
	at, wake := r.Deadline()
	if !at.IsZero() {
		t.Fatal(at)
	}
	var got []byte
	emit := func(b []byte) { got = append(got, b[19]) }
	for _, i := range []byte{6, 2, 4, 9} {
		var b [29]byte
		b[0], b[4], b[8], b[9], b[28] = Ordered, 1, i, 0x45, i
		arrival := now
		if i == 9 {
			arrival = arrival.Add(10 * time.Millisecond)
		}
		if !r.Push(b[:], arrival, emit) {
			t.Fatal("не принят", i)
		}
	}
	select {
	case <-wake:
	default:
		t.Fatal("нет пробуждения")
	}
	at, _ = r.Deadline()
	if at.Sub(now) != 40*time.Millisecond {
		t.Fatal(at)
	}
	r.Tick(at.Add(-time.Nanosecond), emit)
	if len(got) != 0 {
		t.Fatal(got)
	}
	r.Tick(at, emit)
	if !slices.Equal(got, []byte{2, 4, 6}) {
		t.Fatal(got)
	}
	at, _ = r.Deadline()
	if at.Sub(now) != 50*time.Millisecond {
		t.Fatal(at)
	}
	r.Tick(at, emit)
	r.Tick(now.Add(31*time.Second), emit)
	at, _ = r.Deadline()
	if !at.IsZero() || !slices.Equal(got, []byte{2, 4, 6, 9}) {
		t.Fatal(at, got)
	}
}

func TestStreamRecord(t *testing.T) {
	scratch := make([]byte, wire.HdrRoom+wire.MaxRecord)
	for _, tc := range []struct {
		size           int
		class          Class
		batch, ordered bool
		want           int
	}{
		{64, Normal, true, false, 8}, {64, Bulk, true, false, 8}, {1200, Bulk, true, false, 6},
		{1439, Bulk, true, false, 5}, {2039, Bulk, true, false, 3}, {64, Normal, false, false, 1},
		{64, Fast, true, false, 1}, {64, Bulk, true, true, 1},
	} {
		q := NewQueue()
		for i := range 10 {
			b := make([]byte, tc.size)
			b[0], b[1] = 0x45, byte(i)
			d := Decision{Class: tc.class}
			if tc.ordered {
				d.Seq = uint32(i + 1)
			}
			if !q.Push(b, d) {
				t.Fatal(tc)
			}
		}
		p := q.pop(t.Context())
		row, n, count, payload := q.StreamRecord(p, scratch, tc.batch)
		if count != tc.want || n > wire.MaxPlain-wire.ChannelHeader || len(q.lanes[tc.class]) != 10-count {
			t.Fatal(tc, count, n)
		}
		if count == 1 {
			if &row[wire.HdrRoom] != &p.Data()[0] || n != len(p.Data()) || n != payload {
				t.Fatal(tc)
			}
		} else {
			i := 0
			if !wire.BatchIter(row[wire.HdrRoom:wire.HdrRoom+n], func(packet []byte) {
				if len(packet) != tc.size || packet[0] != 0x45 || packet[1] != byte(i) {
					t.Fatal(tc, i)
				}
				i++
			}) || i != count || payload != count*tc.size {
				t.Fatal(tc)
			}
		}
		p.Release()
	}
	q := NewQueue()
	for range 8 {
		q.Push([]byte{0x45}, Decision{Class: Normal})
	}
	q.Push([]byte{0x45}, Decision{Class: Bulk})
	p := q.pop(t.Context())
	_, _, count, _ := q.StreamRecord(p, scratch, true)
	p.Release()
	if count != 4 || q.pop(t.Context()).Class != Bulk {
		t.Fatal("не соблюдено чередование", count)
	}
}

// Смена числа путей не должна вложить кадр 07 в обычную пачку.
func TestStreamRecordChangePaths(t *testing.T) {
	q := NewQueue()
	for i, seq := range []uint32{0, 0, 1, 0} {
		b := packet(64, 6, false)
		b[40] = byte(i)
		if !q.Push(b, Decision{Class: Bulk, Flow: 1, Seq: seq}) {
			t.Fatal(i)
		}
	}
	scratch := make([]byte, wire.HdrRoom+wire.MaxRecord)
	for i, want := range []int{2, 1, 1} {
		p := q.pop(t.Context())
		row, n, count, _ := q.StreamRecord(p, scratch, true)
		b := row[wire.HdrRoom : wire.HdrRoom+n]
		if count != want || b[0] != []byte{wire.CtlBatch, Ordered, 0x45}[i] {
			t.Fatalf("запись %d, кадров %d, тип %x", i, count, b[0])
		}
		p.Release()
	}
}
