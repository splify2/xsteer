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

func (h *Hub) trafficRules() []qos.Rule {
	rules := h.opt.Conf.Traffic
	if policy, ok := h.opt.Policy.(interface{ TrafficRules() []qos.Rule }); ok {
		rules = policy.TrafficRules()
	}
	return rules
}

func (h *Hub) dispatch(d *session, p []byte) {
	now := nowMS()
	var paths qos.Paths[*session]
	shared := true
	for i := range wire.ConnsMax {
		if s := h.slots(d.peer)[i].Load(); s != nil && s.out != nil && s.classes == d.classes && s.reachable(now) {
			if s != d && !d.packets.SharedPath(s.packets) {
				shared = false
			}
			paths.Add(s, s.packets != nil, &s.priorityUntil)
		}
	}
	limit := 0
	if policy, ok := h.opt.Policy.(interface{ BulkPaths() int }); ok && paths.Len() > 1 {
		limit = policy.BulkPaths()
	}
	// У нескольких XLD1 на один адрес общая очередь линии. Делим TCP
	// между ними по потокам. Переход из Normal на чередование по пакетам
	// посреди окна TCP обгоняет накопленный хвост и вызывает повторы.
	// Явную настройку BulkPaths и разнородные пути сохраняем.
	var decision qos.Decision
	sequence := d.classes && paths.Len() > 1 && limit != 1
	if sequence && hashTCP(p, limit, shared) {
		decision = h.flows.ObserveSharedTCP(d.peer, p, time.Now(), h.trafficRules())
	} else {
		decision = h.flows.Observe(d.peer, p, time.Now(), h.trafficRules(), sequence)
	}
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

func hashTCP(ip []byte, limit int, shared bool) bool {
	return limit == 0 && shared && len(ip) >= 20 && ip[9] == 6
}

func (h *Hub) transmit(ctx context.Context, s *session, nc net.Conn) {
	tune := transport.TuneTun(nc)
	striped := false
	seeded := false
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
		if !seeded && pkt.Class != qos.Fast && s.packets.Wide() {
			seeded = true
			for i := range wire.ConnsMax {
				if alt := h.slots(s.peer)[i].Load(); alt != nil {
					s.packets.SeedBulk(alt.packets)
				}
			}
		}
		if !striped && pkt.Class == qos.Bulk && data[0] == qos.Ordered {
			transport.StartStriping(nc)
			striped = true
		}
		batch := !h.opt.NoBatch && s.classes
		row, n, packets, payload := s.packets.Record(s.out, pkt, scratch, batch)
		if !pkt.Datagram && batch && pkt.Class == qos.Bulk && data[0] == qos.Ordered {
			var err error
			packets, payload, err = s.tx.WriteOrdered(s.st, s.out, pkt, scratch)
			if err != nil {
				return err
			}
		} else if !pkt.Datagram {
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
