package service

import (
	"github.com/splify2/xsteer/conf"
	"testing"
	"time"
)

func TestReceiveProbe(t *testing.T) {
	now := time.Now()
	p := receiveProbe{started: now}
	if p.observe(now, 0, 250000) != 0 || p.observe(now.Add(time.Second), 0, 1_000_000) != 0 {
		t.Fatal("нет второго потока")
	}
	if v := p.observe(now.Add(2*time.Second), 1, 1_250_000); v != 10000 || p.rate.Load() != v {
		t.Fatal(v)
	}
	h := conf.ReceiveHistory{}.Record(now, 10000)
	if h.Rate(now.Add(24*time.Hour)) != 0 || h.Record(now, 20000).Rate(now) != 17500 {
		t.Fatal(h)
	}
	c := conf.Conf{History: h}
	if c.ReceiveRate() != 10000 {
		t.Fatal(c.ReceiveRate())
	}
	c.ReceiveKbps = 12345
	if c.ReceiveRate() != 12345 {
		t.Fatal("настройка не имеет приоритета")
	}
}
