package client

import (
	"context"
	"time"

	"github.com/splify2/xsteer/tun"
	"github.com/splify2/xsteer/wire"
	"github.com/splify2/xsteer/xlink"
)

// Непрерывная полка считается по фактически переданным байтам всех
// соединений. Это работает и с сертификатом, разрешающим только xtun.
type plateau struct {
	since, last, low time.Time
	lo, hi           uint64
	expanded         bool
}

func (p *plateau) sample(now time.Time, rate uint64, limited bool) bool {
	if !p.last.IsZero() && now.Sub(p.last) > 6*time.Second {
		*p = plateau{}
	}
	p.last = now
	if p.expanded {
		if limited || rate*100 < p.lo*80 || rate > p.hi*wire.ConnsMax*112/100 {
			if p.low.IsZero() {
				p.low = now
			}
			if now.Sub(p.low) >= 6*time.Second {
				*p = plateau{}
			}
		} else {
			p.low = time.Time{}
		}
		return p.expanded
	}
	if rate < 256 || limited {
		*p = plateau{}
		return false
	}
	if p.since.IsZero() || max(p.hi, rate)*100 > min(p.lo, rate)*112 {
		p.since, p.hi, p.lo = now, rate, rate
	} else {
		p.hi, p.lo = max(rate, p.hi), min(rate, p.lo)
	}
	p.expanded = now.Sub(p.since) > 30*time.Second
	return p.expanded
}

// Только scale меняет число соединений. Все они пишут в один TUN,
// читает его лишь нулевое соединение. Пакеты идут сразу в очередь пути.
func (c *Client) scale(ctx context.Context, dev tun.Device, name string) {
	var state plateau
	var stop [wire.ConnsMax]context.CancelFunc
	var done [wire.ConnsMax]chan struct{}
	resize := func(count int) {
		c.parallel.Store(count > 1)
		for id := 1; id < wire.ConnsMax; id++ {
			if stop[id] != nil && id >= count {
				stop[id]()
				<-done[id]
				stop[id] = nil
			} else if stop[id] == nil && id < count {
				child, cancel := context.WithCancel(ctx)
				stop[id] = cancel
				joined := make(chan struct{})
				done[id] = joined
				go func() { defer close(joined); c.worker(child, id, dev, name) }()
			}
		}
	}
	defer resize(1)
	if c.opt.Conns > 0 {
		resize(min(c.opt.Conns, wire.ConnsMax))
		<-ctx.Done()
		return
	}
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	var tx, rx uint64
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			if elapsed := now.Sub(last).Milliseconds(); elapsed >= 2000 {
				a, b := c.stats.txBytes.Load(), c.stats.rxBytes.Load()
				rate := max(a-tx, b-rx) * 8 / uint64(elapsed)
				tx, rx, last = a, b, now
				status := c.pathStatus[0].Load()
				limited := status != nil && (status.Local.Class == xlink.Endpoint || status.Local.Class == xlink.Congestion)
				if limit := c.opt.Conf.LinkKbps; limit > 0 && rate*10 >= uint64(limit)*9 {
					limited = true
				}
				state.sample(now, rate, limited)
			}
			count := 1
			if state.expanded {
				count = wire.ConnsMax
			}
			resize(count)
		}
	}
}
