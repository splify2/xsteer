package hub

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/internal/qos"
	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/transport"
	"github.com/splify2/xsteer/wire"
	"github.com/splify2/xsteer/xlink"
)

type pathState struct {
	book   xlink.Book
	local  xlink.Book
	mu     sync.Mutex
	budget map[[32]byte]bucket
	links  xlink.Book
}
type bucket struct {
	at time.Time
	n  int
}

func (p *pathState) admit(k [32]byte) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.budget == nil {
		p.budget = make(map[[32]byte]bucket)
	}
	now := time.Now()
	for id, b := range p.budget {
		if now.Sub(b.at) >= time.Minute {
			delete(p.budget, id)
		}
	}
	b := p.budget[k]
	if b.n >= 12 || b.n == 0 && len(p.budget) >= 256 {
		return false
	}
	if b.n == 0 {
		b.at = now
	}
	b.n++
	p.budget[k] = b
	return true
}
func (h *Hub) PathStatus() map[string]xlink.Report {
	out := make(map[string]xlink.Report)
	local := h.paths.local.Recent(12 * time.Second)
	for id, r := range h.paths.book.Recent(12 * time.Second) {
		r = corroborate(r, local[id])
		out[fmt.Sprintf("%s/%d", conf.KeyEncode(id.Key), id.Conn)] = r
	}
	for id, r := range local {
		out[fmt.Sprintf("локально/%s/%d", conf.KeyEncode(id.Key), id.Conn)] = r
	}
	for id, r := range h.paths.links.Snapshot() {
		out[fmt.Sprintf("хаб/%s/%d", conf.KeyEncode(id.Key), id.Conn)] = r
	}
	return out
}

// В файле состояния оставляем числовые поля и понятный оператору вывод.
func (h *Hub) statusJSON() ([]byte, error) {
	type view struct {
		xlink.Report
		Summary  string         `json:"summary,omitempty"`
		Switches []xlink.Switch `json:"switches,omitempty"`
	}
	reports := h.PathStatus()
	rows := make(map[string]view, len(reports))
	for k, r := range reports {
		v := view{Report: r}
		if local, ok := reports["локально/"+k]; ok {
			v.Summary = xlink.Describe(r, local.Capacity)
		}
		rows[k] = v
	}
	for id, events := range h.paths.book.History() {
		key := fmt.Sprintf("%s/%d", conf.KeyEncode(id.Key), id.Conn)
		v, ok := rows[key]
		if !ok {
			v.Summary = "Свежих измерений нет"
		}
		v.Switches = events
		rows[key] = v
	}
	return json.Marshal(rows)
}
func (h *Hub) pathTrust() provider.Trust {
	if h.opt.Policy != nil {
		t, _ := h.opt.Policy.Directory()
		if h.trust != nil && h.opt.Conf.RevokedFile != "" {
			extra, _ := h.trust.Snapshot()
			t.Revoked = append(slices.Clone(t.Revoked), extra.Revoked...)
		}
		return t
	}
	if h.trust != nil {
		t, _ := h.trust.Snapshot()
		return t
	}
	return h.opt.Conf.Trust
}

func (h *Hub) directory(trust provider.Trust) (xlink.Directory, []byte) {
	if h.opt.Policy == nil {
		return xlink.Load(h.opt.Conf.ServiceDir, trust)
	}
	_, raw := h.opt.Policy.Directory()
	d, err := xlink.Verify(raw, trust, uint64(time.Now().Unix()))
	if err != nil {
		return xlink.Directory{}, nil
	}
	return d, raw
}

func (h *Hub) pathDialer(key [32]byte, addr netip.AddrPort, trust provider.Trust) (xlink.Dialer, error) {
	c := h.opt.Conf
	d := xlink.Dialer{Priv: h.opt.Sec.Priv, Exit: key, Trust: trust, SNI: c.SNI, Brutal: c.BrutalBPS}
	if c.TLSMode != "legacy" {
		var err error
		name := addr.Addr().String()
		if h.opt.Policy != nil {
			dir, _ := h.directory(trust)
			if !xlink.ValidSNI(dir.SNI) {
				return d, noise.ErrChannel
			}
			name = dir.SNI[0]
		}
		d.Carrier, err = transport.NewClientWithCA(name, "", h.opt.PeerCA)
		if err != nil {
			return d, err
		}
	}
	return d, nil
}

func (h *Hub) pathLoop(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	c := h.opt.Conf
	var next time.Time
	var index int
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			data, e := h.statusJSON()
			path := filepath.Join(c.ServiceDir, "xlink.json")
			if e == nil && os.WriteFile(path+".tmp", data, 0600) == nil {
				_ = os.Rename(path+".tmp", path)
			}
			if now.Before(next) {
				continue
			}
			next = now.Add(time.Minute)
			trust := h.pathTrust()
			d, _ := h.directory(trust)
			if len(d.Nodes) == 0 {
				continue
			}
			trust.Names = d.Names()
			n := d.Nodes[index%len(d.Nodes)]
			index++
			me, e := trust.Local(h.opt.Sec.Priv, true, provider.Link, uint64(now.Unix()))
			if _, known := d.Find(me.Key); e != nil || !known || n.Key == me.Key {
				continue
			}
			dial, e := h.pathDialer(n.Key, n.Addr, trust)
			if e != nil {
				continue
			}
			q, remote, e := dial.Probe(ctx, xlink.Path{Key: n.Key, Addr: n.Addr, Transport: n.Modes & -n.Modes}, true, h.paths.links.Snapshot()[xlink.ID{Key: n.Key}])
			if e == nil {
				h.paths.links.Update(time.Now(), xlink.ID{Key: n.Key}, q.Rate, xlink.Report{Rate: q.Rate, RTT: q.RTT})
				if remote.Rate > 0 && remote.RTT > 0 {
					h.paths.links.Update(time.Now(), xlink.ID{Key: n.Key, Conn: 1}, 0, remote)
				}
			}
		}
	}
}

func (h *Hub) servePath(ctx context.Context, nc net.Conn, s *noise.Session, key [32]byte, nested bool, trust provider.Trust) {
	c := h.opt.Conf
	f, p, e := s.Read()
	if e != nil || f.ID != 0 {
		return
	}
	mesh := s.Channel.Mode == noise.MeshMode
	// Синхронизация панели использует тот же проверенный канал хабов.
	// У неё свой диапазон операций и свой период опроса.
	if mesh && h.opt.Policy != nil && f.Op >= 32 {
		h.opt.Policy.Mesh(ctx, nc, s, key, f.Op, p)
		return
	}
	if !h.paths.admit(key) {
		return
	}
	var d xlink.Directory
	if mesh || f.Op == xlink.RelayOp {
		d, _ = h.directory(trust)
		trust.Names = d.Names()
		me, err := trust.Local(h.opt.Sec.Priv, true, provider.Link, uint64(time.Now().Unix()))
		if err != nil {
			return
		}
		if _, ok := d.Find(me.Key); !ok {
			return
		}
		if mesh {
			if peer, ok := d.Find(key); !ok || peer.Name != s.Channel.Peer.Name || me.Key == key {
				return
			}
		}
	}
	if mesh && f.Op == xlink.CapacityOp && len(p) == 0 {
		nc.SetDeadline(time.Now().Add(4 * time.Second))
		_ = xlink.ServeCapacity(s)
		return
	}
	if f.Op == xlink.ProbeOp {
		remote, ok := xlink.Decode(p)
		if !ok {
			return
		}
		local := xlink.Report{Capacity: xlink.Capacity{CPU: noise.CipherKbps(s.Tx.Kind()), Limit: h.linkLimit()}}
		if mesh {
			if remote.Rate > 0 && remote.RTT > 0 {
				h.paths.links.Update(time.Now(), xlink.ID{Key: key, Conn: 1}, 0, remote)
			}
			q := h.paths.links.Snapshot()[xlink.ID{Key: key}]
			local.Rate, local.RTT = q.Rate, q.RTT
		}
		nc.SetDeadline(time.Now().Add(4 * time.Second))
		_ = xlink.ServeProbe(s, local)
		return
	}
	if nested || f.Op != xlink.RelayOp || len(p) < 32 || len(p) > 285 || s.Channel.Peer.Rights&provider.Tun == 0 {
		return
	}
	exit := [32]byte(p)
	target, ok := d.Find(exit)
	if !ok || target.Name != string(p[32:]) {
		return
	}
	me, err := trust.Local(h.opt.Sec.Priv, true, provider.Tun|provider.Link, uint64(time.Now().Unix()))
	if err != nil {
		return
	}
	if mesh {
		if exit != me.Key || s.Write(xlink.ReadyOp, 0, nil) != nil {
			return
		}
		// Только один переход. Внутренний IK заново удостоверяет устройство и его AllowedIPs.
		h.streamInner(ctx, nc, min(s.Channel.Until, d.End))
		return
	}
	if exit == me.Key {
		return
	}
	dial, e := h.pathDialer(exit, target.Addr, trust)
	if e != nil {
		return
	}
	upstream, e := dial.Dial(ctx, xlink.Path{Key: exit, Addr: target.Addr, Transport: target.Modes & -target.Modes})
	if e != nil {
		return
	}
	defer upstream.Close()
	stop := context.AfterFunc(ctx, func() { upstream.Close() })
	defer stop()
	session, e := noise.Connect(upstream, dial.Priv, exit, c.SNI, trust, noise.Channel{Mode: noise.MeshMode, Mask: provider.Link})
	if e != nil {
		return
	}
	defer session.Close()
	upstream.SetDeadline(time.Now().Add(5 * time.Second))
	if xlink.Open(session, exit, target.Name) != nil || s.Write(xlink.ReadyOp, 0, nil) != nil {
		return
	}
	sender := h.startDownlink(nc, key, s.Channel.ReceiveKbps, s.Channel.Receive)
	defer h.stopDownlink(sender)
	until := time.Unix(int64(min(s.Channel.Until, session.Channel.Until, d.End)), 0)
	nc.SetDeadline(until)
	upstream.SetDeadline(until)
	done := make(chan struct{})
	go func() { defer close(done); io.Copy(upstream, nc); upstream.Close(); nc.Close() }()
	io.Copy(nc, upstream)
	nc.Close()
	upstream.Close()
	<-done
}

// В том числе для клиентов с прежним детектором. На сервере проверяем
// серию независимо, с учётом трафика других устройств.
func corroborate(peer, local xlink.Report) xlink.Report {
	if peer.Class == xlink.Congestion {
		if local.Class != peer.Class {
			peer.Class, peer.Confidence = 0, 0
		} else {
			peer.Confidence = min(local.Confidence, peer.Confidence)
		}
	}
	return peer
}

func (h *Hub) replyPath(s *session, key [32]byte, m *xlink.Meter, req xlink.Report, rel uint64, id uint32, serial uint64) error {
	if req.Switch != nil && req.Switch.Connection != s.connID {
		return noise.ErrChannel
	}
	now := time.Now()
	if now.Sub(m.Last()) < time.Second {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sent, received := s.packets.Bytes()
	if s.phase != phEst || s.st.Expired() || req.Received > s.st.TxNext()+sent {
		return noise.ErrChannel
	}
	nc, _ := s.nc.(net.Conn)
	stats := xlink.Stats(nc)
	r := m.Measure(now, req.Received, rel+received, stats)
	if s.packets != nil {
		s.packets.Loss.Store(max(req.Loss, r.Loss))
	}
	r.CPU = noise.CipherKbps(s.tx.Kind())
	r.Limit = h.linkLimit()
	if s.sender != nil {
		if s.sender.negotiated {
			s.sender.request(req.Delivery.Requested)
		}
		// Заявка клиента не измеряет предел аплинка. Передаём цель отдельно.
		r.Delivery = s.sender.snapshot()
	}
	r.Uplink, r.Busy = h.paths.book.UpdateTraffic(now, xlink.ID{Key: key, Conn: s.connID}, m.Outgoing, r.Rate, req)
	rtt := req.RTT
	if rtt == 0 {
		rtt = r.RTT
	}
	r.Class, r.Confidence, r.Shelf = m.PushAt(now, xlink.Sample{Rate: r.Rate, RTT: rtt, Loss: max(r.Loss, req.Loss)}, r.Capacity, req.Capacity)
	r.Classes = h.flows.Snapshot(now, &h.qstats)
	h.paths.local.Update(now, xlink.ID{Key: key, Conn: s.connID}, 0, r)
	var update []byte
	if h.opt.Policy != nil {
		req.Connection = s.connID
		update = h.opt.Policy.Observe(key, corroborate(req, r), serial)
		if metrics, ok := h.opt.Policy.(interface{ ObserveClasses(qos.Stats) }); ok {
			metrics.ObserveClasses(h.flows.Snapshot(now, &h.qstats))
		}
	}
	b := r.Encode()
	if s.sender != nil && s.sender.negotiated {
		b = r.Delivery.Append(b)
	}
	if len(update) != 0 {
		b = append(b, xlink.Fragment(update, id-1)...)
	} else if h.opt.Policy == nil && id%15 == 1 {
		_, list := h.directory(h.pathTrust())
		b = append(b, xlink.Fragment(xlink.UpdateDirectory(list, h.paths.links.Snapshot()), (id-1)/15)...)
	}
	return s.tx.WriteLink(s.st, xlink.ReplyOp, id, b)
}
func readReport(b []byte, classes, receive bool) (xlink.Report, uint32, uint64, error) {
	f, p, e := wire.ParseFrame(b, 2)
	var request uint32
	if receive {
		if len(p) < 4 {
			return xlink.Report{}, 0, 0, noise.ErrChannel
		}
		request = binary.BigEndian.Uint32(p[len(p)-4:])
		if request > noise.MaxReceiveKbps {
			return xlink.Report{}, 0, 0, noise.ErrChannel
		}
		p = p[:len(p)-4]
	}
	var event *xlink.Switch
	if len(p) > xlink.ReportSize+44+8 {
		if len(p) < xlink.ReportSize+xlink.SwitchSize {
			return xlink.Report{}, 0, 0, noise.ErrChannel
		}
		var valid bool
		event, valid = xlink.ReadSwitch(p[len(p)-xlink.SwitchSize:])
		if !valid {
			return xlink.Report{}, 0, 0, noise.ErrChannel
		}
		p = p[:len(p)-xlink.SwitchSize]
	}
	r, serial, ok := xlink.DecodeReport(p)
	if classes {
		if len(p) == xlink.ReportSize+44+8 {
			serial = binary.BigEndian.Uint64(p[len(p)-8:])
			p = p[:len(p)-8]
		}
		r, ok = xlink.DecodeClasses(p)
	}
	if e != nil || !ok || f.Op != xlink.ReportOp || f.ID == 0 {
		return r, 0, 0, noise.ErrChannel
	}
	if event != nil {
		if event.To.Transport != byte(r.Transport) || event.To.Entry.Port() != uint16(r.Port) || binary.BigEndian.Uint32(event.To.Entry.Addr().AsSlice()) != r.EntryIP {
			return r, 0, 0, noise.ErrChannel
		}
		r.Switch = event
	}
	r.Delivery.Requested = request
	return r, f.ID, serial, nil
}

func (h *Hub) linkLimit() uint32 {
	if p, ok := h.opt.Policy.(interface{ LinkKbps() uint32 }); ok {
		return p.LinkKbps()
	}
	return h.opt.Conf.LinkKbps
}
