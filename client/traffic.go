package client

import (
	"context"
	"time"

	"github.com/splify2/xsteer/internal/qos"
	"github.com/splify2/xsteer/tun"
	"github.com/splify2/xsteer/wire"
)

func (c *Client) enqueue(live *streamLive, b []byte) {
	d := c.flows.Observe(0, b, time.Now(), c.opt.Conf.Traffic, false)
	if d.Class != qos.Normal || live.packets == nil && live.priorityUntil.Load() > nowMS() {
		var priority, spare *streamLive
		for i := range c.lanes {
			s := c.lanes[i].Load()
			if s == nil {
				continue
			}
			if priority == nil || priority.packets == nil && s.packets != nil {
				spare, priority = priority, s
			} else if spare == nil {
				spare = s
			}
		}
		if d.Class == qos.Fast && priority != nil {
			live = priority
			priority.priorityUntil.Store(nowMS() + 2000)
		} else if d.Class != qos.Fast && live == priority && spare != nil {
			live = spare
		}
	}
	if !live.out.Push(b, d) {
		c.stats.dropped.Add(1)
	}
}
func (c *Client) sendQueued(ctx context.Context, p *prepared, live *streamLive) error {
	row := make([]byte, wire.HdrRoom+wire.MaxRecord+wire.Tag)
	return live.out.Run(ctx, &c.qstats, func(pkt *qos.Packet) error {
		b := pkt.Data()
		if pkt.Class == qos.Fast && p.packets.Priority(b) || pkt.Class == qos.Normal && p.packets.Send(b) {
			return nil
		}
		live.write.Lock()
		defer live.write.Unlock()
		return p.tx.WriteTun(p.st, row, copy(row[wire.HdrRoom:], b))
	}, func() { c.stats.dropped.Add(1) })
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
			c.stats.dropped.Add(1)
		}
		return
	}
	deliver(pt)
}
