package client

import (
	"context"
	"time"

	"github.com/splify2/xsteer/internal/qos"
	"github.com/splify2/xsteer/route"
	"github.com/splify2/xsteer/transport"
	"github.com/splify2/xsteer/tun"
	"github.com/splify2/xsteer/wire"
)

func (c *Client) enqueue(ctx context.Context, b []byte) {
	d := c.flows.Observe(0, b, time.Now(), c.opt.Conf.Traffic, false)
	var paths qos.Paths[*streamLive]
	for i := range c.lanes {
		if s := c.lanes[i].Load(); s != nil {
			paths.Add(s, s.packets != nil, &s.priorityUntil)
		}
	}
	live := paths.Select(d, route.FlowHash(b), 0, nowMS())
	if live != nil && d.Class == qos.Fast && live.packets.Priority(b) {
		live.tx.Store(nowMS())
		c.stats.txPkts.Add(1)
		c.stats.txBytes.Add(uint64(len(b)))
		return
	}
	var queued bool
	if paths.Len() == 1 {
		queued = live.out.PushSingle(ctx, b, d)
	} else if live != nil {
		queued = live.out.Push(b, d)
	}
	if !queued {
		c.stats.queueDrop.Add(1)
		c.stats.dropped.Add(1)
	}
}

func (c *Client) sendQueued(ctx context.Context, p *prepared, live *streamLive) error {
	tune := transport.TuneTun(p.nc)
	scratch := make([]byte, wire.HdrRoom+wire.MaxRecord)
	return live.out.Run(ctx, &c.qstats, func(pkt *qos.Packet) error {
		if tune != nil && pkt.Class != qos.Fast {
			tune()
		}
		b := pkt.Data()
		dg := pkt.Class == qos.Fast && !pkt.ACK && p.packets.Priority(b) || pkt.Class == qos.Normal && !pkt.TCP() && p.packets.Send(b)
		packets, payload := 1, len(b)
		if !dg {
			batch := !c.opt.NoBatch && live.classes && (p.packets == nil || pkt.Class == qos.Bulk || pkt.TCP())
			row, n, count, size := live.out.StreamRecord(pkt, scratch, batch)
			packets, payload = count, size
			live.write.Lock()
			err := p.tx.WriteTun(p.st, row, n)
			live.write.Unlock()
			if err != nil {
				return err
			}
		}
		live.tx.Store(nowMS())
		c.stats.txPkts.Add(uint64(packets))
		c.stats.txBytes.Add(uint64(payload))
		return nil
	}, func() { c.stats.queueDrop.Add(1); c.stats.dropped.Add(1) })
}
func (c *Client) receive(s *sess, id int, pt []byte, dev tun.Device, live *streamLive) {
	deliver := func(b []byte) {
		if live.out != nil {
			c.flows.Observe(0, b, time.Now(), c.opt.Conf.Traffic, false)
		}
		c.onFrame(s, id, b, dev)
	}
	if live.classes && len(pt) > 0 && pt[0] == qos.Ordered {
		if !c.order.Push(pt, time.Now(), deliver) {
			c.stats.orderDrop.Add(1)
			c.stats.dropped.Add(1)
		}
		return
	}
	deliver(pt)
}

func (c *Client) flush(dev tun.Device) {
	at := time.Now()
	err := dev.Flush()
	c.qstats.Measure(qos.Device, at, time.Now())
	if err != nil {
		c.stats.tunDrop.Add(1)
		c.stats.dropped.Add(1)
	}
}
