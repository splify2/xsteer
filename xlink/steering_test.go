package xlink

import (
	"testing"
	"time"
)

func TestEvidence(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		rate, rtt, loss, busy uint32
		reason                Reason
		class                 uint32
	}{
		{"всплеск", 8000, 32000, 0, 0, "", Unknown},
		{"чужой замер", 8000, 127000, 50, 85000, "", Endpoint},
		{"свой замер", 92000, 250000, 50, 0, "", Endpoint},
		{"простой", 0, 32000, 500, 0, "", Unknown},
		{"задержка", 8000, 120000, 0, 0, Delay, Congestion},
		{"потери", 8000, 32000, 50, 0, Loss, Congestion},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var d Detector
			var k, p uint32
			a := Capacity{CPU: 500000, Limit: 100000}
			b := a
			b.Busy = tc.busy
			for i := 0; i <= 26; i++ {
				s := Sample{Rate: 8000, RTT: 32000}
				if i == 7 {
					s.RTT = 84000
				}
				if i >= 11 {
					s = Sample{Rate: tc.rate, RTT: tc.rtt, Loss: tc.loss}
				}
				k, p, _ = d.PushAt(time.Unix(int64(i*2), 0), s, a, b)
				if i < 26 && (d.Degradation() != "" || k == Congestion) {
					t.Fatal("ранняя реакция", i, k, p)
				}
			}
			if k != tc.class || d.Degradation() != tc.reason {
				t.Fatal(k, p, d.Degradation())
			}
			k, p, _ = d.PushAt(time.Unix(60, 0), Sample{RTT: 32000}, a, b)
			if d.Degradation() != "" || k != 0 || p != 0 {
				t.Fatal("пропуск", k, p)
			}
		})
	}
}
func TestCostAndConfirmation(t *testing.T) {
	base := Sample{Rate: 10000, RTT: 100000}
	if Improves(base, Sample{Rate: 10000000, RTT: 81000}, 0) || !Improves(base, Sample{Rate: 10000, RTT: 80000}, 0) {
		t.Fatal("20%")
	}
	if Improves(Sample{RTT: 50000}, Sample{Rate: 1, RTT: 36000}, 0) {
		t.Fatal("15 мс")
	}
	if Cost(base, 0) != 100000 || Cost(base, 20000) != 112500 {
		t.Fatal("вес полосы")
	}
	if Eligible("", time.Hour) || Eligible(Loss, MinStay-time.Nanosecond) || !Eligible(Delay, MinStay) {
		t.Fatal("минимальное время")
	}
	n := 0
	_, _, ok := Select([]Path{{Transport: 1}}, base, 0, func(Path) (Sample, error) {
		n++
		return Sample{Rate: 10000, RTT: uint32(n) * 50000}, nil
	})
	if ok || n != 2 {
		t.Fatal("одиночная проба", n)
	}
}

func TestDecayAndRetry(t *testing.T) {
	if RetryDelay(0) != 120*time.Second || RetryDelay(time.Second) != 30*time.Second || RetryDelay(time.Minute) != time.Minute {
		t.Fatal("интервал перепроверки")
	}
	var d Detector
	push := func(sec int, rtt uint32) (uint32, uint32) {
		k, c, _ := d.PushAt(time.Unix(int64(sec), 0), Sample{Rate: 8000, RTT: rtt}, Capacity{}, Capacity{})
		return k, c
	}
	for sec := 0; sec < 14; sec += 2 {
		push(sec, 32000)
	}
	for sec := 14; sec <= 44; sec += 2 {
		push(sec, 120000)
	}
	for j, c := range []uint32{45, 22, 0} {
		k, p := push(46+j*2, 32000)
		if p != c || (k == Congestion) != (c > 0) || d.Degradation() != "" {
			t.Fatal(k, p, d.Degradation())
		}
	}
	for sec := 52; sec <= 370; sec += 2 {
		push(sec, 112000)
	}
	if d.base != 112000 || d.Degradation() != "" {
		t.Fatal("устаревшая база", d.base)
	}
}
