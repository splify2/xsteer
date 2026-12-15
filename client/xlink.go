package client

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sort"
	"sync/atomic"
	"time"

	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/tun"
	"github.com/splify2/xsteer/wire"
	"github.com/splify2/xsteer/xlink"
)

type PathStatus struct {
	Connection     int
	Local, Peer    xlink.Report
	Entry, Summary string
}
type prepared struct {
	classes               bool
	nc                    net.Conn
	packets               *noise.TunPackets
	channel               noise.Channel
	stopRevoked           context.CancelFunc
	st                    *wire.Stream
	tx, rx                *noise.Keys
	mtu                   int
	enabled               bool
	path                  xlink.Path
	action, result, shelf uint32
}

func (p *prepared) close() {
	if p.stopRevoked != nil {
		p.stopRevoked()
	}
	p.nc.Close()
	if p.packets != nil {
		p.packets.Close()
	}
	p.tx.Close()
	p.rx.Close()
}

type monitor struct {
	owner    *Client
	serial   atomic.Uint64
	assembly xlink.Assembly
	current  *prepared
	home     xlink.Path
	meter    xlink.Meter
	list     xlink.Directory
	id       int
	seq      atomic.Uint32
	at       atomic.Int64
	sent     atomic.Uint64
	report   atomic.Pointer[xlink.Report]
	lastID   atomic.Uint32
	sample   uint32
	requests chan search
}
type search struct {
	report    xlink.Report
	remote    xlink.Capacity
	list      xlink.Directory
	candidate bool
}

func (c *Client) startMonitor(p *prepared, home xlink.Path, id int) *monitor {
	if !p.enabled {
		return nil
	}
	m := &monitor{owner: c, current: p, home: home, id: id, requests: make(chan search, 1)}
	m.list = c.currentCatalog().list
	m.serial.Store(m.list.Serial)
	r := &xlink.Report{Capacity: xlink.Capacity{CPU: noise.CipherKbps(p.tx.Kind()), Limit: c.opt.Conf.LinkKbps},
		EntryIP: binary.BigEndian.Uint32(p.path.Addr.Addr().AsSlice()), Port: uint32(p.path.Addr.Port()), Transport: uint32(p.path.Transport),
		Action: p.action, Result: p.result, Shelf: p.shelf}
	if p.path.Transport == 2 {
		r.Limit = xlink.Limit(r.Limit, c.opt.Conf.BrutalBPS)
	}
	r.Delivery.Requested = p.channel.ReceiveKbps
	m.report.Store(r)
	return m
}
func (m *monitor) send() error {
	id := m.seq.Add(1)
	m.sent.Store(m.current.st.TxNext())
	m.at.Store(nowMS())
	r := *m.report.Load()
	body := r.Encode()
	if m.current.classes && m.owner != nil {
		r.Classes = m.owner.flows.Snapshot(time.Now(), &m.owner.qstats)
		body = r.EncodeClasses()
	}
	if serial := m.serial.Load(); serial != 0 {
		body = binary.BigEndian.AppendUint64(body, serial)
	}
	if m.current.channel.Receive {
		body = binary.BigEndian.AppendUint32(body, r.Delivery.Requested)
	}
	return m.current.tx.WriteLink(m.current.st, xlink.ReportOp, id, body)
}
func (c *Client) observe(m *monitor, pt []byte, rel uint64) error {
	f, b, e := wire.ParseFrame(pt, 2)
	if e != nil || f.Op != xlink.ReplyOp || f.ID <= m.lastID.Load() || f.ID > m.seq.Load() || len(b) < xlink.ReportSize || m.current.st.Expired() {
		return noise.ErrChannel
	}
	sent, received := m.current.packets.Bytes()
	peer, ok := xlink.Decode(b[:xlink.ReportSize])
	if !ok || peer.Received > m.sent.Load()+wire.MaxRecord+sent {
		return noise.ErrChannel
	}
	m.lastID.Store(f.ID)
	now := time.Now()
	extra := b[xlink.ReportSize:]
	if m.current.channel.Receive {
		v, ok := xlink.ReadDelivery(extra)
		if !ok {
			return noise.ErrChannel
		}
		peer.Delivery = v
		extra = extra[xlink.DeliverySize:]
	}
	if len(extra) > 0 {
		trust, _ := c.trust.Snapshot()
		raw := m.assembly.Add(extra)
		if len(m.list.SNI) > 0 {
			m.list = c.acceptDirectory(raw, trust).list
			m.serial.Store(m.list.Serial)
		} else {
			list, e := xlink.ReadDirectory(raw, trust, uint64(now.Unix()))
			if n, ok := list.Find(m.home.Key); e == nil && len(list.SNI) == 0 && list.Start >= m.list.Start && (trust.Names == nil || ok && n.Name == trust.Names[m.home.Key]) {
				m.list = list
			}
		}
	}
	stats := xlink.Stats(m.current.nc)
	if stats.RTT == 0 || m.current.path.Key != m.home.Key {
		stats.RTT = uint32(max(int64(1), nowMS()-m.at.Load()) * 1000)
	}
	r := m.meter.Measure(now, peer.Received, rel+received, stats)
	prev := m.report.Load()
	r.EntryIP, r.Port, r.Transport = prev.EntryIP, prev.Port, prev.Transport
	r.Action, r.Result = prev.Action, prev.Result
	r.Capacity = prev.Capacity
	// Отправитель сообщает фактические режим, цель и подтверждения.
	// Собственная заявка относится к следующему отчёту.
	r.Delivery = peer.Delivery
	r.Delivery.Requested = prev.Delivery.Requested
	// Без истории не фиксируем скорость на разгоне BBR. Пробуем
	// Brutal только при повторяющихся потерях на одиночном пути.
	if m.current.channel.Receive && !c.parallel.Load() && peer.Delivery.Mode == "bbr" && peer.Delivery.Loss > 0 && r.Delivery.Requested == 0 && peer.Delivery.Delivered >= 256 && c.flows.Snapshot(now, &c.qstats).Bulk > 0 {
		if m.sample != 0 {
			r.Delivery.Requested = min(noise.MaxReceiveKbps, max(m.sample, peer.Delivery.Delivered))
		}
		m.sample = peer.Delivery.Delivered
	} else {
		m.sample = 0
	}
	r.Uplink, r.Busy = c.paths.Update(now, xlink.ID{Key: m.home.Key, Conn: m.id}, m.meter.Outgoing, peer)
	r.Loss = max(r.Loss, peer.Loss)
	if p := m.current.packets; p != nil {
		p.Loss.Store(r.Loss)
	}
	r.Class, r.Confidence, r.Shelf = m.meter.Push(xlink.Sample{Rate: r.Rate, RTT: r.RTT, Loss: r.Loss}, r.Capacity, peer.Capacity)
	if r.Shelf == 0 && r.Action != 0 {
		r.Shelf = m.current.shelf
	}
	m.report.Store(&r)
	st := &PathStatus{m.id, r, peer, m.current.path.Addr.String(), xlink.Describe(r, peer.Capacity)}
	c.pathStatus[m.id].Store(st)
	if (r.Class != prev.Class && r.Class != 0 || r.Action != 0 && prev.Received == 0) && now.After(c.logAfter[m.id]) {
		c.logf("xlink %d — %s %s", m.id, st.Entry, st.Summary)
		c.logAfter[m.id] = now.Add(time.Minute)
	}
	if c.opt.Conf.Transport == "auto" {
		select {
		case m.requests <- search{r, peer.Capacity, m.list, m.meter.Candidate}:
		default:
		}
	}
	return nil
}

// Сначала измеряем весь маршрут. Для другой ноды это включает плечо до выхода.
func candidates(current, home xlink.Path, list xlink.Directory, now uint64, round int) []xlink.Path {
	other := home
	other.Transport = 3 - home.Transport
	out := []xlink.Path{}
	modes := byte(3)
	if n, ok := list.Find(home.Key); ok {
		modes = n.Modes
	}
	if current != home && modes&home.Transport != 0 {
		out = append(out, home)
	}
	if current != other && modes&other.Transport != 0 {
		out = append(out, other)
	}
	if list.End <= now || list.Start > now {
		return out
	}
	nodes := append([]xlink.Node{}, list.Nodes...)
	sort.SliceStable(nodes, func(i, j int) bool {
		rank := func(n xlink.Node) uint64 {
			return uint64(n.Rate) * uint64(100-n.Load) * 10000 / (100000 + uint64(n.RTT))
		}
		return rank(nodes[i]) > rank(nodes[j])
	})
	var pool []xlink.Path
	for pass := 0; pass < 2; pass++ {
		for _, n := range nodes {
			if n.Load >= 100 || n.Addr == home.Addr {
				continue
			}
			tr := home.Transport
			if n.Modes&tr == 0 {
				tr = 3 - tr
			}
			if pass == 1 {
				tr = 3 - tr
			}
			p := xlink.Path{Key: n.Key, Addr: n.Addr, Transport: tr}
			if n.Modes&tr != 0 && p != current {
				pool = append(pool, p)
			}
		}
	}
	// Не тратим весь бюджет на первый вход с двумя транспортами.
	for i := 0; i < len(pool) && len(out) < 3; i++ {
		out = append(out, pool[(round+i)%len(pool)])
	}
	return out
}
func (c *Client) change(ctx context.Context, m *monitor, ready chan<- *prepared) {
	cfg := c.opt.Conf
	trust, _ := c.trust.Snapshot()
	dial := xlink.Dialer{Priv: c.opt.Sec.Priv, Exit: m.home.Key, Trust: trust, SNI: cfg.SNI, Brutal: cfg.BrutalBPS, ReceiveKbps: cfg.ReceiveRate(), Control: c.dialControl}
	forPath := func(p xlink.Path) xlink.Dialer {
		d := dial
		live := c.currentCatalog()
		d.Carrier, d.SNI = live.carrier, live.cfg.SNI
		if p.Key != m.home.Key && len(live.list.SNI) == 0 {
			d.Carrier = d.Carrier.ForPeer(p.Addr.Addr())
		}
		if d.Control == nil && !c.opt.Managed && c.opt.Routes && p.Addr.Addr() != m.home.Addr.Addr() {
			d.Control = tun.AlternateControl(c.devs[0].Name(), m.home.Addr.Addr())
		}
		return d
	}
	cur := m.current
	round := 0
	for {
		select {
		case <-ctx.Done():
			return
		case req := <-m.requests:
			now := time.Now()
			// При фиксированном числе путей оставляем место для пробы.
			// Автоматическое расширение само проверяет ограничение канала.
			if c.parallel.Load() && (c.opt.Conns == 0 || c.opt.Conns >= wire.ConnsMax) || now.Before(c.probeAfter[m.id]) {
				continue
			}
			r := req.report
			back := cur.path != m.home && r.Class != xlink.Plateau
			if !back && !req.candidate {
				continue
			}
			if !c.probing.CompareAndSwap(false, true) {
				continue
			}
			c.probeAfter[m.id] = now.Add(2 * time.Minute)
			if c.opt.KillSwitch || c.opt.FixedEndpoint {
				// Даже при фиксированном IP маска транспортов выхода обязательна.
				n, ok := req.list.Find(m.home.Key)
				req.list = xlink.Directory{}
				if ok {
					req.list.Nodes = []xlink.Node{n}
				}
			}
			if names := req.list.Names(); names != nil {
				dial.Trust.Names = names
			}
			paths := candidates(cur.path, m.home, req.list, uint64(now.Unix()), round)
			if !back && len(req.list.Nodes) > 0 {
				round++
			}
			if back {
				if len(paths) == 0 || paths[0] != m.home {
					c.probing.Store(false)
					continue
				}
				paths = paths[:1]
			}
			best, q, ok := xlink.Choose(cur.path, paths, xlink.Quality{Rate: r.Rate, RTT: r.RTT}, r.Class == xlink.Plateau, back, cur.shelf, func(p xlink.Path) (xlink.Quality, error) {
				v, _, e := forPath(p).Probe(ctx, p, false, r)
				return v, e
			})
			c.probing.Store(false)
			if !ok || ctx.Err() != nil {
				continue
			}
			if !back && (r.CPU == 0 || req.remote.CPU == 0 || uint64(min(r.CPU, req.remote.CPU)) < 2*uint64(r.Rate)) {
				continue
			}
			if best.Addr != m.home.Addr && req.list.End <= uint64(time.Now().Unix()) {
				continue
			}
			nc, e := forPath(best).Dial(ctx, best)
			if e != nil {
				continue
			}
			next, e := c.prepare(ctx, m.id, nc, best)
			if e != nil {
				nc.Close()
				continue
			}
			if !next.enabled {
				next.close()
				continue
			}
			next.action = 1
			if best.Key != m.home.Key {
				next.action = 2
			}
			if best == m.home {
				next.action = 3
			}
			next.result, next.shelf = q.Rate, r.Rate
			if back {
				next.shelf = cur.shelf
			}
			select {
			case ready <- next:
			case <-ctx.Done():
				next.close()
			}
			return
		}
	}
}
func (c *Client) homePath(nc net.Conn) xlink.Path {
	p := xlink.Path{Key: c.hub.pub, Addr: netip.AddrPortFrom(netip.AddrFrom4(c.hub.addr), uint16(c.streamPort())), Transport: 1}
	if _, ok := nc.(noise.DatagramConn); ok {
		p.Transport = 2
	}
	return p
}
