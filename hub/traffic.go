package hub

import (
	"context"
	"net"
	"time"

	"github.com/splify2/xsteer/internal/qos"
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
	var paths [wire.ConnsMax]*session
	n := 0
	for i := range wire.ConnsMax {
		if s := h.slots(d.peer)[i].Load(); s != nil && s.out != nil && s.classes == d.classes {
			paths[n] = s
			n++
		}
	}
	decision := h.classify(d.peer, p, d.classes)
	if n > 0 {
		for i, s := range paths[:n] {
			if s.packets != nil {
				paths[0], paths[i] = paths[i], paths[0]
				break
			}
		}
		switch decision.Class {
		case qos.Fast:
			d = paths[0]
			d.priorityUntil.Store(nowMS() + 2000)
		case qos.Bulk:
			first := 0
			if n > 2 || n == 2 && paths[0].priorityUntil.Load() > nowMS() {
				first = 1
			}
			if d.classes {
				width := n - first
				if policy, ok := h.opt.Policy.(interface{ BulkPaths() int }); ok && policy.BulkPaths() > 0 {
					width = min(width, policy.BulkPaths())
				}
				d = paths[first+int(decision.Seq%uint32(width))]
			}
		case qos.Normal:
			if n > 1 && d == paths[0] && d.packets == nil && d.classes && d.priorityUntil.Load() > nowMS() {
				d = paths[1+int(decision.Flow%uint32(n-1))]
			}
		}
	}
	if !d.out.Push(p, decision) {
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
		s.downPkts++
		h.stats.txPkts.Add(1)
		h.stats.txBytes.Add(uint64(len(data)))
		return nil
	}, func() { h.stats.dropped.Add(1) })
	if err != nil {
		nc.Close()
	}
}
