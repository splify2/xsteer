// Package latency measures parallel echo requests without waiting for replies.
package latency

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"sync"
	"time"
)

const Port = 43127

type Probe struct {
	mu    sync.Mutex
	start []time.Time
	rtt   []time.Duration
}

func (p *Probe) Send(icmp bool) []byte {
	b := make([]byte, 100)
	p.mu.Lock()
	id := len(p.start)
	p.start = append(p.start, time.Now())
	p.rtt = append(p.rtt, 0)
	p.mu.Unlock()
	binary.BigEndian.PutUint32(b[8:], uint32(id))
	if icmp {
		b[0] = 8
		binary.BigEndian.PutUint16(b[4:], Port)
		binary.BigEndian.PutUint16(b[6:], uint16(id))
		var s uint32
		for i := 0; i < len(b); i += 2 {
			s += uint32(binary.BigEndian.Uint16(b[i:]))
		}
		for s > 65535 {
			s = s>>16 + s&65535
		}
		binary.BigEndian.PutUint16(b[2:], ^uint16(s))
	}
	return b
}
func (p *Probe) Reply(b []byte) {
	if len(b) != 100 || b[0] != 0 {
		return
	}
	now := time.Now()
	i := int(binary.BigEndian.Uint32(b[8:]))
	p.mu.Lock()
	defer p.mu.Unlock()
	if i >= 0 && i < len(p.rtt) && p.rtt[i] == 0 {
		p.rtt[i] = now.Sub(p.start[i])
	}
}

// Report uses send order for jitter. All times are in microseconds.
func (p *Probe) Report(name string, from, to time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var v []int64
	var prev, sum int64
	lost := 0
	for i, t := range p.start {
		if t.Before(from) || !t.Before(to) {
			continue
		}
		us := p.rtt[i].Microseconds()
		if us == 0 {
			lost++
			continue
		}
		if prev != 0 {
			sum += max(prev-us, us-prev)
		}
		prev = us
		v = append(v, us)
	}
	slices.Sort(v)
	q := func(f float64) int64 {
		if len(v) == 0 {
			return -1
		}
		return v[int(math.Ceil(float64(len(v))*f))-1]
	}
	b, _ := json.Marshal(map[string]int64{"p50": q(.50), "p95": q(.95), "p99": q(.99), "jitter": sum / int64(max(1, len(v)-1)), "lost": int64(lost), "received": int64(len(v))})
	fmt.Printf("LATENCY %s %s\n", name, b)
}

func Run(stop <-chan struct{}, send func()) {
	ticker := time.NewTicker(time.Second / 64)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			send()
		}
	}
}
