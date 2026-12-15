package client

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/tun"
	"github.com/splify2/xsteer/wire"
	"github.com/splify2/xsteer/xlink"
)

type location struct {
	entry, home xlink.Path
	sample      xlink.Sample
	since       time.Time
	event       *xlink.Switch
}

func (l location) route() xlink.Route {
	exit := l.home.Addr
	if l.home.Key == l.entry.Key {
		exit = l.entry.Addr
	}
	return xlink.Route{Entry: l.entry.Addr, Exit: exit, Transport: l.entry.Transport, Sample: l.sample}
}

type routing struct {
	mu      sync.Mutex
	slots   [wire.ConnsMax]location
	history []xlink.Switch
}

func (r *routing) last(id int) location {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.slots[id]
}
func (r *routing) measured(id int, s xlink.Sample) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.slots[id].sample = s
}
func (r *routing) snapshot() (location, []xlink.Switch) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.slots[0], slices.Clone(r.history)
}

func (c *Client) publish(id int, p *prepared) {
	r := &c.routing
	r.mu.Lock()
	old := r.slots[id]
	now := time.Now()
	l := location{entry: p.path, home: p.home, sample: p.quality, since: now}
	from := old.route()
	if !from.Entry.IsValid() && id == 0 && c.opt.Previous.Entry.IsValid() {
		from = c.opt.Previous
		p.reason = xlink.Manual
	}
	event := xlink.Switch{At: now.UnixMilli(), Connection: id, From: from, To: l.route(), Reason: p.reason}
	changed := event.Valid()
	if changed {
		c.probeAfter[id] = time.Time{}
		l.event = &event
		r.history = append(r.history, event)
		if len(r.history) > 32 {
			r.history = r.history[1:]
		}
	} else if old.entry == p.path && old.home.Key == p.home.Key {
		l.since, l.event = old.since, old.event
	}
	r.slots[id] = l
	p.event, p.since = l.event, l.since
	r.mu.Unlock()
	if changed {
		c.logf("%s · %s → %s", event, c.routeName(from.Entry), c.routeName(p.path.Addr))
	}
}
func (c *Client) routeName(addr netip.AddrPort) string {
	for _, n := range c.currentCatalog().list.Nodes {
		if n.Addr == addr {
			if n.Name != "" {
				return n.Name
			}
			return conf.KeyFP(n.Key)
		}
	}
	if peer := c.opt.Conf.Peers[0]; addr == c.origin() {
		if peer.Name != "" {
			return peer.Name
		}
		return conf.KeyFP(c.hub.pub)
	}
	return addr.String()
}

func (c *Client) origin() netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4(c.hub.addr), uint16(c.streamPort()))
}

func (c *Client) allowed(addr netip.AddrPort) bool {
	if addr == c.origin() {
		return true
	}
	if c.opt.KillSwitch || c.opt.FixedEndpoint || c.opt.Pinned {
		return false
	}
	return c.opt.AllowEndpoint == nil || c.opt.AllowEndpoint(addr)
}

func (c *Client) dialer(home, p xlink.Path, list xlink.Directory) xlink.Dialer {
	live := c.currentCatalog()
	trust := live.cfg.Trust
	if c.opt.Conf.Provider {
		trust, _ = c.trust.Snapshot()
	}
	if names := list.Names(); names != nil {
		trust.Names = names
	}
	cfg := live.cfg
	d := xlink.Dialer{Priv: c.opt.Sec.Priv, Exit: home.Key, Trust: trust, Carrier: live.carrier, SNI: cfg.SNI, Brutal: cfg.BrutalBPS, ReceiveKbps: cfg.ReceiveRate(), Control: c.dialControl}
	if p.Key != c.hub.pub && len(list.SNI) == 0 {
		d.Carrier = d.Carrier.ForPeer(p.Addr.Addr())
	}
	if d.Control == nil && !c.opt.Managed && c.opt.Routes && p.Addr.Addr() != c.origin().Addr() {
		d.Control = tun.AlternateControl(c.devs[0].Name(), c.origin().Addr())
	}
	return d
}

func (c *Client) openPath(ctx context.Context, id int, home, p xlink.Path, list xlink.Directory) (*prepared, error) {
	d := c.dialer(home, p, list)
	if !c.allowed(p.Addr) || d.Trust.IsRevoked(p.Key) || d.Trust.IsRevoked(home.Key) {
		return nil, errNoPath
	}
	timeout := 4 * time.Second
	if p.Transport == 2 && p.Key == home.Key {
		timeout = 1500 * time.Millisecond
	}
	if c.recovering() && p.Key == home.Key {
		timeout = 1200 * time.Millisecond
		if p.Transport == 2 {
			timeout = 900 * time.Millisecond
		}
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	nc, err := d.Dial(dialCtx, p)
	cancel()
	if err != nil {
		return nil, err
	}
	next, err := c.prepare(ctx, id, nc, p, home)
	if err != nil {
		nc.Close()
		return nil, err
	}
	return next, nil
}

var errNoPath = errors.New("нет разрешённого пути к выбранному узлу")

func usable(list xlink.Directory, p xlink.Path) bool {
	for _, n := range list.Nodes {
		if n.Key == p.Key && n.Addr == p.Addr && n.Modes&p.Transport != 0 {
			return true
		}
	}
	return false
}

func (c *Client) removed(l location, list xlink.Directory) bool {
	if !c.opt.Conf.Provider {
		return false
	}
	trust, _ := c.trust.Snapshot()
	if trust.IsRevoked(l.entry.Key) || trust.IsRevoked(l.home.Key) {
		return true
	}
	// В XSN2 профиль может отсутствовать в списке входов.
	if len(list.SNI) == 0 && l.entry.Key == c.hub.pub {
		// У одного ключа XSN2 могут быть несколько портов.
		for _, n := range list.Nodes {
			if n.Key == l.entry.Key && n.Addr == l.entry.Addr {
				return n.Modes&l.entry.Transport == 0
			}
		}
		return false
	}
	if _, ok := list.Find(l.home.Key); !ok && len(list.SNI) != 0 {
		return true
	}
	n, present := list.Find(l.entry.Key)
	return !present || n.Modes&l.entry.Transport == 0
}

// Сначала восстанавливаем именно работавший путь, в том числе после
// смены сети. Возврат на исходный адрес не является целью переподключения.
func (c *Client) reconnect(ctx context.Context, id int) (*prepared, error) {
	live := c.currentCatalog()
	list := live.list
	last := c.routing.last(id)
	reason := xlink.Down
	err := errNoPath
	// Вход B к выходу A и прямой выход B требуют разных рукопожатий.
	type target struct {
		exit  [32]byte
		entry xlink.Path
	}
	tried := make(map[target]bool)
	attempt := func(home, p xlink.Path) *prepared {
		k := target{home.Key, p}
		if tried[k] || ctx.Err() != nil || c.opt.Pinned && (home.Key != c.hub.pub || p.Key != c.hub.pub) {
			return nil
		}
		tried[k] = true
		next, e := c.openPath(ctx, id, home, p, list)
		if e != nil {
			err = e
			return nil
		}
		next.reason = reason
		stats := xlink.Stats(next.nc)
		if stats.RTT != 0 {
			next.quality.RTT = stats.RTT
		}
		return next
	}
	home := xlink.Path{Key: c.hub.pub, Addr: c.origin()}
	if id > 0 && c.opt.Conf.Provider {
		// Не открываем второй выход параллельно с поиском основного.
		if c.lanes[0].Load() == nil {
			return nil, errNoPath
		}
		home = c.routing.last(0).home
	} else if last.entry.Addr.IsValid() {
		home = last.home
	}
	// В auto не закрепляем TCP на следующем подключении после
	// временного отказа UDP. Учитываем маску транспорта из каталога.
	preferred := func(exit, entry xlink.Path) *prepared {
		if live.cfg.Transport == "auto" && entry.Transport == 1 && live.modes(entry.Key)&2 != 0 {
			q := entry
			q.Transport = 2
			if exit.Key == q.Key {
				exit.Transport = 2
			}
			if p := attempt(exit, q); p != nil {
				return p
			}
			if exit.Key == entry.Key {
				exit.Transport = entry.Transport
			}
		}
		return attempt(exit, entry)
	}
	if last.entry.Addr.IsValid() {
		if c.removed(last, list) {
			reason = xlink.Removed
		} else if last.home.Key == home.Key {
			if p := preferred(home, last.entry); p != nil {
				return p, nil
			}
		}
	}
	// Если живо другое соединение, его выход по-прежнему достижим.
	// После полного отказа можно менять выход и при фиксированных 2–4 соединениях.
	shared := false
	if id == 0 && c.parallel.Load() {
		for lane := 1; lane < len(c.lanes); lane++ {
			if c.lanes[lane].Load() == nil {
				continue
			}
			other := c.routing.last(lane)
			if other.home.Key != home.Key || c.removed(other, list) {
				continue
			}
			shared = true
			if p := preferred(other.home, other.entry); p != nil {
				return p, nil
			}
		}
	}
	var exits []xlink.Path
	if n, ok := list.Find(home.Key); ok && len(list.SNI) > 0 {
		home.Addr = n.Addr
	}
	exits = append(exits, home)
	if id == 0 && !shared && list.Serial != 0 && list.End > uint64(time.Now().Unix()) && c.probe == nil && !c.opt.Pinned {
		for _, n := range list.Nodes {
			if n.Key != home.Key && c.allowed(n.Addr) {
				exits = append(exits, xlink.Path{Key: n.Key, Addr: n.Addr})
			}
		}
	}
	for _, exit := range exits {
		modes := live.modes(exit.Key)
		if modes == 0 {
			if exit.Key == home.Key {
				reason = xlink.Removed
			}
			continue
		}
		for _, tr := range []byte{2, 1} {
			if modes&tr == 0 {
				continue
			}
			exit.Transport = tr
			if p := attempt(exit, exit); p != nil {
				return p, nil
			}
		}
		// До смены выхода пробуем сохранить его через другой вход.
		if exit.Key == home.Key && c.probe == nil && list.End > uint64(time.Now().Unix()) && c.opt.Conf.Provider {
			budget := 3
			for _, n := range list.Nodes {
				if n.Key == exit.Key || !c.allowed(n.Addr) {
					continue
				}
				for _, tr := range []byte{2, 1} {
					if live.modes(n.Key)&tr == 0 || budget == 0 {
						continue
					}
					budget--
					if p := attempt(exit, xlink.Path{Key: n.Key, Addr: n.Addr, Transport: tr}); p != nil {
						return p, nil
					}
				}
			}
		}
	}
	return nil, err
}

func sample(r xlink.Report) xlink.Sample { return xlink.Sample{Rate: r.Rate, RTT: r.RTT, Loss: r.Loss} }
func entryIP(p xlink.Path) uint32        { return binary.BigEndian.Uint32(p.Addr.Addr().AsSlice()) }
