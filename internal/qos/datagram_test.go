package qos

import (
	"testing"
	"time"

	"github.com/splify2/xsteer/csum"
)

type queueVector struct {
	Class          string
	BDP, Limit     int64
	Size, Accepted int
	Ordered        bool
	AQM            []struct {
		MS, Wait int64
		Left     int
		ECT      byte
		TCPFlow  uint32
		Action   string
	}
}

func TestAdaptiveQueue(t *testing.T) {
	clean := true
	q := NewAdaptiveQueue(func() int64 { return 0 }, func() bool { return clean })
	ip := packet(1200, 6, false)
	for _, k := range []Class{Normal, Bulk} {
		for i, stream := range []bool{true, false, true} {
			clean = stream
			ip[4] = byte(i)
			if !q.Push(ip, Decision{Class: k}) {
				t.Fatal("отказ очереди")
			}
		}
		if got := q.bytes[k].used.Load(); got != int64(len(ip)) {
			t.Fatal("бюджет", got)
		}
		for i := range 3 {
			p := q.pop(t.Context())
			if p.Data()[4] != byte(i) || (p.budget != nil) != (i == 1) {
				t.Fatal("смена режима изменила очередь")
			}
			p.Release()
		}
		if q.bytes[k].used.Load() != 0 {
			t.Fatal("утечка бюджета")
		}
	}
}

func (v *queueVector) check(t *testing.T) {
	t.Helper()
	d := Decision{Class: Normal}
	if v.Class == "bulk" {
		d.Class = Bulk
	} else if v.Class != "normal" {
		t.Fatal(v.Class)
	}
	if v.Ordered {
		d.Seq = 1
		d.Flow = 1
	}
	if got := DatagramBudget(v.BDP); got != v.Limit {
		t.Fatal("бюджет", got)
	}
	q := NewDatagramQueue(func() int64 { return v.BDP }, true)
	b := packet(v.Size, 17, false)
	for i := range v.Accepted + 1 {
		if q.Push(b, d) != (i < v.Accepted) {
			t.Fatal("приём", i)
		}
	}
	for range v.Accepted {
		q.pop(t.Context()).Release()
	}
	if q.bytes[d.Class].used.Load() != 0 {
		t.Fatal("не возвращены байты")
	}
	for i, step := range v.AQM {
		b[1], b[9] = step.ECT, 17
		if step.TCPFlow != 0 {
			d.Flow = step.TCPFlow
			b[9], b[32] = 6, 0x50
		}
		if !q.Push(b, d) {
			t.Fatal("приём после опустошения")
		}
		p := q.pop(t.Context())
		now := time.UnixMilli(step.MS)
		p.at = now.Add(-time.Duration(step.Wait) * time.Millisecond)
		action := "send"
		if q.aqm[p.Class].reject(p, now, step.Left) {
			action = "drop"
		}
		ip := p.Data()
		if v.Ordered {
			ip = ip[9:]
		}
		if ip[1]&3 == 3 {
			if csum.Of(ip[:20]) != 0 {
				t.Fatal("контрольная сумма CE")
			}
			action = "ce"
		}
		p.Release()
		if step.Action != action {
			t.Fatalf("шаг %d, %s", i, action)
		}
	}
}
