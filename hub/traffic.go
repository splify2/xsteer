package hub

import (
	"context"
	"net"
	"time"

	"github.com/splify2/xsteer/internal/qos"
	"github.com/splify2/xsteer/route"
	"github.com/splify2/xsteer/transport"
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
	now := nowMS()
	var paths qos.Paths[*session]
	for i := range wire.ConnsMax {
		if s := h.slots(d.peer)[i].Load(); s != nil && s.out != nil && s.classes == d.classes && s.reachable(now) {
			paths.Add(s, s.packets != nil, &s.priorityUntil)
		}
	}
	limit := 0
	if policy, ok := h.opt.Policy.(interface{ BulkPaths() int }); ok && paths.Len() > 1 {
		limit = policy.BulkPaths()
	}
	// Единственный поток уже упорядочен транспортом. Номер,
	// потерянный до записи, иначе задержит все следующие пакеты.
	decision := h.classify(d.peer, p, d.classes && paths.Len() > 1 && limit != 1)
	d = paths.Select(decision, route.FlowHash(p), limit, now)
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
	tune := transport.TuneTun(nc)
	striped := false
	scratch := make([]byte, wire.HdrRoom+wire.MaxRecord)
	err := s.out.Run(ctx, &h.qstats, func(pkt *qos.Packet) error {
		if tune != nil && pkt.Class != qos.Fast {
			tune()
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.phase != phEst || !s.reachable(nowMS()) {
			return net.ErrClosed
		}
		data := pkt.Data()
		if !striped && pkt.Class == qos.Bulk && data[0] == qos.Ordered {
			transport.StartStriping(nc)
			striped = true
		}
		dg := false
		if pkt.Class == qos.Fast {
			dg = !pkt.ACK && s.packets.Priority(data)
		} else if pkt.Class != qos.Bulk && !pkt.TCP() {
			dg = s.packets.Send(data)
		}
		packets, payload := 1, len(data)
		if !h.opt.NoBatch && s.classes && pkt.Class == qos.Bulk && data[0] == qos.Ordered {
			var err error
			packets, payload, err = s.tx.WriteOrdered(s.st, s.out, pkt, scratch)
			if err != nil {
				return err
			}
		} else if !dg {
			batch := !h.opt.NoBatch && s.classes && (s.packets == nil || pkt.Class == qos.Bulk || pkt.TCP())
			row, n, count, size := s.out.StreamRecord(pkt, scratch, batch)
			packets, payload = count, size
			if e := s.tx.WriteTun(s.st, row, n); e != nil {
				return e
			}
		}
		s.downPkts.Add(uint64(packets))
		h.stats.txPkts.Add(uint64(packets))
		h.stats.txBytes.Add(uint64(payload))
		return nil
	}, func() { h.stats.dropped.Add(1) })
	if err != nil {
		nc.Close()
	}
}

func (w *worker) flushDevice() error {
	at := time.Now()
	err := w.dev.Flush()
	w.h.qstats.Measure(qos.Device, at, time.Now())
	return err
}
