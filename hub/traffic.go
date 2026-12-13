package hub

import (
	"context"
	"net"
	"time"

	"github.com/splify2/xsteer/internal/qos"
	"github.com/splify2/xsteer/route"
	"github.com/splify2/xsteer/wire"
)

func (h *Hub) classify(peer int, p []byte, sequence bool) qos.Decision {
	rules := h.opt.Conf.Traffic
	if policy, ok := h.opt.Policy.(interface{ TrafficRules() []qos.Rule }); ok {
		rules = policy.TrafficRules()
	}
	return h.flows.Observe(peer, p, time.Now(), rules, sequence)
}

func (h *Hub) dispatch(d *session, p []byte) {
	decision := h.classify(d.peer, p, d.classes)
	var paths qos.Paths[*session]
	for i := range wire.ConnsMax {
		if s := h.slots(d.peer)[i].Load(); s != nil && s.out != nil && s.classes == d.classes {
			paths.Add(s, s.packets != nil, &s.priorityUntil)
		}
	}
	limit := 0
	if policy, ok := h.opt.Policy.(interface{ BulkPaths() int }); ok && decision.Class == qos.Bulk {
		limit = policy.BulkPaths()
	}
	d = paths.Select(decision, route.FlowHash(p), limit, nowMS())
	if d != nil && decision.Class == qos.Fast && d.packets != nil {
		d.sender.priority()
		if d.packets.Priority(p) {
			d.downPkts.Add(1)
			h.stats.txPkts.Add(1)
			h.stats.txBytes.Add(uint64(len(p)))
			return
		}
	}
	if d == nil || !d.out.Push(p, decision) {
		h.stats.dropped.Add(1)
	}
}

func (h *Hub) transmit(ctx context.Context, s *session, nc net.Conn) {
	row := make([]byte, wire.HdrRoom+wire.MaxRecord+wire.Tag)
	err := s.out.Run(ctx, &h.qstats, func(pkt *qos.Packet) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.phase != phEst {
			return net.ErrClosed
		}
		data := pkt.Data()
		dg := false
		if pkt.Class == qos.Fast {
			dg = s.packets.Priority(data)
		} else if pkt.Class != qos.Bulk {
			dg = s.packets.Send(data)
		}
		if !dg {
			size := copy(row[wire.HdrRoom:], data)
			if e := s.tx.WriteTun(s.st, row, size); e != nil {
				return e
			}
		}
		s.downPkts.Add(1)
		h.stats.txPkts.Add(1)
		h.stats.txBytes.Add(uint64(len(data)))
		return nil
	}, func() { h.stats.dropped.Add(1) })
	if err != nil {
		nc.Close()
	}
}
