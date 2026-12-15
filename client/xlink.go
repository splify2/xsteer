package client

import (
	"context"
	"encoding/binary"
	"net"
	"sort"
	"sync/atomic"
	"time"

	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/wire"
	"github.com/splify2/xsteer/xlink"
)

type PathStatus struct {
	Connection     int
	Local, Peer    xlink.Report
	Entry, Summary string
}
type prepared struct {
	rekey                 bool
	detector              *xlink.Detector
	since, series         time.Time
	event                 *xlink.Switch
	events                bool
	home                  xlink.Path
	reason                xlink.Reason
	quality               xlink.Sample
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
	at       [8]atomic.Int64
	sent     atomic.Uint64
	report   atomic.Pointer[xlink.Report]
	lastID   atomic.Uint32
	sample   uint32
	latest   atomic.Pointer[search]
	requests chan struct{}
}
type search struct {
	at, series time.Time
	report     xlink.Report
	list       xlink.Directory
	reason     xlink.Reason
	demand     uint32
}

func (c *Client) startMonitor(p *prepared, home xlink.Path, id int) *monitor {
	if !p.enabled {
		return nil
	}
	m := &monitor{owner: c, current: p, home: home, id: id, requests: make(chan struct{}, 1)}
	if p.detector != nil {
		m.meter = xlink.NewEpoch(time.Now(), *p.detector)
		p.detector = nil
	}
	m.list = c.currentCatalog().list
	m.serial.Store(m.list.Serial)
	r := &xlink.Report{Switch: p.event, Capacity: xlink.Capacity{CPU: noise.CipherKbps(p.tx.Kind()), Limit: c.opt.Conf.LinkKbps},
		EntryIP: entryIP(p.path), Port: uint32(p.path.Addr.Port()), Transport: uint32(p.path.Transport),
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
	m.at[id%8].Store(time.Since(epoch).Microseconds())
	r := *m.report.Load()
	body := r.Encode()
	if m.current.classes && m.owner != nil {
		r.Classes = m.owner.flows.Snapshot(time.Now(), &m.owner.qstats)
		body = r.EncodeClasses()
	}
	if serial := m.serial.Load(); serial != 0 {
		body = binary.BigEndian.AppendUint64(body, serial)
	}
	if m.current.events && r.Switch != nil {
		body = r.Switch.Append(body)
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
		raw := m.assembly.Add(extra)
		if len(m.list.SNI) > 0 {
			m.list = c.acceptDirectory(raw).list
			m.serial.Store(m.list.Serial)
		} else {
			trust, _ := c.trust.Snapshot()
			list, e := xlink.ReadDirectory(raw, trust, uint64(now.Unix()))
			if n, ok := list.Find(m.home.Key); e == nil && len(list.SNI) == 0 && list.Start >= m.list.Start && (trust.Names == nil || ok && n.Name == trust.Names[m.home.Key]) {
				m.list = list
				c.rememberEntries(list)
			}
		}
	}
	stats := xlink.Stats(m.current.nc)
	// На холостом QUIC сглаженный RTT остаётся высоким и после
	// устранения задержки. Для длительности серии нужен именно RTT
	// этого обмена с выходом, в том числе через промежуточный вход.
	stats.RTT = 0
	sentAt := m.at[f.ID%8].Load()
	if m.seq.Load()-f.ID < 8 {
		stats.RTT = uint32(max(int64(1), time.Since(epoch).Microseconds()-sentAt))
	}
	r := m.meter.Measure(now, peer.Received, rel+received, stats)
	prev := m.report.Load()
	r.EntryIP, r.Port, r.Transport = prev.EntryIP, prev.Port, prev.Transport
	r.Switch, r.Action, r.Result = prev.Switch, prev.Action, prev.Result
	r.Capacity = prev.Capacity
	// Отправитель сообщает фактические режим, цель и подтверждения.
	// Собственная заявка относится к следующему отчёту.
	r.Delivery = peer.Delivery
	r.Delivery.Requested = prev.Delivery.Requested
	// Без истории не фиксируем скорость на разгоне BBR. Пробуем
	// Brutal только при повторяющихся потерях на одиночном пути.
	if !m.current.packets.Wide() && m.current.channel.Receive && !c.parallel.Load() && peer.Delivery.Mode == "bbr" && peer.Delivery.Loss > 0 && r.Delivery.Requested == 0 && peer.Delivery.Delivered >= 256 && c.flows.Snapshot(now, &c.qstats).Bulk > 0 {
		if m.sample != 0 {
			r.Delivery.Requested = min(noise.MaxReceiveKbps, max(m.sample, peer.Delivery.Delivered))
		}
		m.sample = peer.Delivery.Delivered
	} else {
		m.sample = 0
	}
	r.Uplink, r.Busy = c.paths.UpdateTraffic(now, xlink.ID{Key: m.home.Key, Conn: m.id}, m.meter.Outgoing, r.Rate, peer)
	r.Loss = max(r.Loss, peer.Loss)
	if p := m.current.packets; p != nil {
		p.Loss.Store(r.Loss)
	}
	r.Class, r.Confidence, r.Shelf = m.meter.PushAt(now, sample(r), r.Capacity, peer.Capacity)
	c.routing.measured(m.id, sample(r))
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
	req := &search{at: now, report: r, list: m.list, reason: m.meter.Degradation()}
	if live := c.currentCatalog(); live.list.End != 0 {
		req.list = live.list
	}
	if c.removed(location{entry: m.current.path, home: m.home}, req.list) {
		m.latest.Store(nil)
		return errNoPath
	}
	if req.reason != "" {
		req.series = now
		if prev := m.latest.Load(); prev != nil && prev.reason == req.reason {
			req.series = prev.series
		}
		flows := c.flows.Snapshot(now, &c.qstats)
		if flows.Bulk > 0 && flows.Fast == 0 {
			req.demand = r.Rate
		}
	}
	m.latest.Store(req)
	if req.reason != "" {
		select {
		case m.requests <- struct{}{}:
		default:
		}
	}
	return nil
}

// Сначала измеряем весь маршрут. Для другой ноды это включает плечо до выхода.
func candidates(current, home xlink.Path, list xlink.Directory, now uint64, round int, demand uint32) []xlink.Path {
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
			return xlink.Cost(xlink.Sample{RTT: n.RTT, Rate: n.Rate}, demand)
		}
		return rank(nodes[i]) < rank(nodes[j])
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
func (c *Client) stillEligible(m *monitor, next *prepared) bool {
	req := m.latest.Load()
	if req == nil || req.reason != next.reason || !req.series.Equal(next.series) || time.Since(req.at) > xlink.MaxGap {
		return false
	}
	list := req.list
	if v := c.currentCatalog(); v.list.End != 0 {
		list = v.list
	}
	if c.removed(location{entry: next.path, home: next.home}, list) {
		return false
	}
	if next.path.Addr != m.home.Addr && (!usable(list, next.path) || list.End <= uint64(time.Now().Unix())) {
		return false
	}
	return xlink.Eligible(req.reason, time.Since(m.current.since)) && xlink.Improves(sample(req.report), next.quality, req.demand)
}

func (c *Client) change(ctx context.Context, m *monitor, ready chan<- *prepared) {
	round := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.requests:
		}
		req := m.latest.Load()
		if req == nil || ctx.Err() != nil {
			continue
		}
		now := time.Now()
		if !xlink.Eligible(req.reason, now.Sub(m.current.since)) || now.Before(c.probeAfter[m.id]) {
			continue
		}
		if c.parallel.Load() && (c.opt.Conns == 0 || c.opt.Conns >= wire.ConnsMax) {
			continue
		}
		if !c.probing.CompareAndSwap(false, true) {
			continue
		}
		c.probeAfter[m.id] = now.Add(xlink.RetryDelay(c.opt.ProbeEvery))
		next := c.searchPath(ctx, m, req, round)
		round++
		c.probing.Store(false)
		if next == nil {
			continue
		}
		select {
		case ready <- next:
		case <-ctx.Done():
			next.close()
			return
		}
	}
}

func (c *Client) searchPath(ctx context.Context, m *monitor, req *search, round int) *prepared {
	cur, home := m.current.path, m.home
	paths := c.alternatives(cur, home, req.list, round, req.demand, m.current.packets.Available())
	c.logf("xlink %d — %s, проверяю путей %d", m.id, req.reason.Text(), len(paths))
	best, q, ok := xlink.Select(paths, sample(req.report), req.demand, func(p xlink.Path) (xlink.Sample, error) {
		if current := m.latest.Load(); ctx.Err() != nil || current == nil || current.reason != req.reason || !current.series.Equal(req.series) || time.Since(current.at) > xlink.MaxGap {
			return xlink.Sample{}, errNoPath
		}
		v, _, err := c.dialer(home, p, req.list).Probe(ctx, p, false, req.report)
		if err != nil {
			c.logf("xlink %d — проба не удалась, %v", m.id, err)
		} else {
			c.logf("xlink %d — проба %d мкс, %d ‰, %d кбит/с", m.id, v.RTT, v.Loss, v.Rate)
		}
		return v, err
	})
	if !ok || ctx.Err() != nil || !c.stillEligible(m, &prepared{path: best, home: home, quality: q, reason: req.reason, series: req.series}) {
		return nil
	}
	next, err := c.openPath(ctx, m.id, home, best, req.list)
	if err != nil {
		c.logf("xlink %d — рукопожатие на новом пути не прошло, %v", m.id, err)
		return nil
	}
	if !next.enabled {
		next.close()
		return nil
	}
	next.reason, next.quality, next.series = req.reason, q, req.series
	next.action = 1
	if best.Key != home.Key {
		next.action = 2
	} else if best == home {
		next.action = 3
	}
	next.result = q.Rate
	next.shelf = req.report.Shelf
	return next
}

func (c *Client) alternatives(cur, home xlink.Path, list xlink.Directory, round int, demand uint32, datagrams bool) []xlink.Path {
	mode := c.opt.Conf.Transport
	// Пока работает DATAGRAM, не уходим с него на TCP по результату
	// короткой пробы. У потока без DATAGRAM сохраняем запасной вход.
	if mode == "auto" && cur.Transport == 2 && datagrams {
		mode = "quic"
	}
	allowed := func(p xlink.Path) bool {
		return c.allowed(p.Addr) && (!c.opt.Pinned || p.Key == c.hub.pub) &&
			(mode != "tcp" || p.Transport == 1) && (mode != "quic" || p.Transport == 2)
	}
	if mode == "tcp" || mode == "quic" {
		list.Nodes = append([]xlink.Node(nil), list.Nodes...)
		for i := range list.Nodes {
			if mode == "tcp" {
				list.Nodes[i].Modes &= 1
			} else {
				list.Nodes[i].Modes &= 2
			}
		}
	}
	var out []xlink.Path
	for _, p := range candidates(cur, home, list, uint64(time.Now().Unix()), round, demand) {
		if allowed(p) {
			out = append(out, p)
		}
	}
	return out
}
