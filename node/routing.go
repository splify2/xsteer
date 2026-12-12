package node

import (
	"bytes"
	"context"
	"net"
	"time"

	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/wire"
)

const (
	routeOpen = 40 + iota
	routeSlots
	routePacket
	routePing
)

type hop struct {
	id   string
	send chan []byte
}
type routing struct {
	local   map[int]int
	update  chan struct{}
	uplink  *hop
	remote  map[int]*hop
	deliver func(int, []byte)
}

func newRouting() routing {
	return routing{local: map[int]int{}, remote: map[int]*hop{}, update: make(chan struct{}, 1)}
}
func (n *Node) Receiver(f func(int, []byte)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.routes.deliver = f
}
func (n *Node) Relay(to int, p []byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.enqueue(to, p)
}
func (n *Node) enqueue(to int, p []byte) {
	s := &n.data.Network
	dst := n.routes.uplink
	if s.Manager == n.id {
		dst = n.routes.remote[to]
		if dst == nil || !s.activeDevice(to, dst.id) {
			return
		}
	} else if dst == nil || dst.id != s.Manager {
		return
	}
	select {
	case dst.send <- bytes.Clone(p):
	default:
	}
}

// Адрес слота восстанавливаем из пула, не доверяя индексу из пакета.
func (s *Network) slot(ip uint32) int {
	i := int(ip - be.Uint32(s.Pool.Addr().AsSlice()) - 2)
	if s.Pool.String() == "10.76.0.0/15" {
		if ip >= 0x0a4d0002 {
			i = int(ip - 0x0a4d0002)
		} else {
			i += 65533
		}
	}
	if i < 0 || i >= len(s.Devices) || s.address(i) != ip {
		return -1
	}
	return i
}
func (n *Node) receive(h *hop, manager bool, p []byte) {
	if len(p) > wire.MTUDefault || !ipv4(p) {
		return
	}
	n.mu.Lock()
	s := &n.data.Network
	from, to := s.slot(be.Uint32(p[12:])), s.slot(be.Uint32(p[16:]))
	if from < 0 || to < 0 || from == to || manager != (n.id == s.Manager) {
		n.mu.Unlock()
		return
	}
	if manager {
		if n.routes.remote[from] != h || !s.activeDevice(from, h.id) {
			n.mu.Unlock()
			return
		}
		if n.routes.local[to] == 0 {
			if n.routes.remote[to] != h {
				n.enqueue(to, p)
			}
			n.mu.Unlock()
			return
		}
	} else if n.routes.uplink != h || s.Manager != h.id || s.index.blocked[s.Devices[from].Key] {
		n.mu.Unlock()
		return
	}
	deliver := n.routes.deliver
	n.mu.Unlock()
	if deliver != nil {
		deliver(to, p)
	}
}

func (n *Node) connectRouter(ctx context.Context) {
	for ctx.Err() == nil {
		n.mu.Lock()
		s := &n.data.Network
		m, ca, priv, trust := *s.member(s.Manager), s.TLSCA, n.data.Private, n.trust(s)
		n.mu.Unlock()
		if m.ID != n.id {
			if nc, e := dialMember(ctx, m, ca, 3*time.Second); e == nil {
				if x, e := noise.Connect(nc, priv, m.Key, "", trust, noise.Channel{Mode: noise.Mesh, Mask: provider.Link}); e == nil {
					if x.Write(routeOpen, 0, nil) == nil {
						n.routeSession(ctx, nc, x, m.Key, false)
					}
					x.Close()
				}
				nc.Close()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func (n *Node) routeSession(ctx context.Context, nc net.Conn, x *noise.Session, key Key, manager bool) {
	h := &hop{id: id(key), send: make(chan []byte, 256)}
	n.mu.Lock()
	s := &n.data.Network
	m := s.member(h.id)
	if m == nil || m.Key != key || h.id == n.id || m.Name != x.Channel.Peer.Name || manager != (s.Manager == n.id) || !manager && s.Manager != h.id {
		n.mu.Unlock()
		return
	}
	if !manager {
		n.routes.uplink = h
	}
	n.mu.Unlock()
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(ctx, func() { nc.Close() })
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cancel()
		n.writeRoutes(ctx, nc, x, h, manager)
	}()
	defer func() {
		cancel()
		nc.Close()
		<-done
		stop()
		n.mu.Lock()
		defer n.mu.Unlock()
		if n.routes.uplink == h {
			n.routes.uplink = nil
		}
		for slot, r := range n.routes.remote {
			if r == h {
				delete(n.routes.remote, slot)
			}
		}
	}()
	for {
		nc.SetReadDeadline(time.Now().Add(45 * time.Second))
		f, p, err := x.Read()
		if err != nil {
			return
		}
		switch {
		case f.Op == routePacket && f.ID == 0:
			n.receive(h, manager, p)
		case f.Op == routePing && f.ID == 0 && len(p) == 0:
		case f.Op == routeSlots && manager && f.ID < 2 && len(p) == 4096:
			n.mu.Lock()
			start := int(f.ID) * 32768
			for i := start; i < min(start+32768, len(n.data.Network.Devices)); i++ {
				if p[(i-start)/8]&(1<<(i%8)) != 0 && n.data.Network.activeDevice(i, h.id) {
					n.routes.remote[i] = h
				} else if n.routes.remote[i] == h {
					delete(n.routes.remote, i)
				}
			}
			n.mu.Unlock()
		default:
			return
		}
	}
}

func (n *Node) writeRoutes(ctx context.Context, nc net.Conn, x *noise.Session, h *hop, manager bool) {
	timer := time.NewTicker(10 * time.Second)
	defer timer.Stop()
	var update <-chan struct{}
	if !manager {
		update = n.routes.update
	}
	for {
		nc.SetWriteDeadline(time.Now().Add(20 * time.Second))
		n.mu.Lock()
		owner := n.data.Network.Manager
		valid := manager && owner == n.id || !manager && owner == h.id
		var slots [8192]byte
		if !manager {
			for i := range n.routes.local {
				slots[i/8] |= 1 << (i % 8)
			}
		}
		n.mu.Unlock()
		if !valid {
			return
		}
		if manager {
			if x.Write(routePing, 0, nil) != nil {
				return
			}
		} else if x.Write(routeSlots, 0, slots[:4096]) != nil || x.Write(routeSlots, 1, slots[4096:]) != nil {
			return
		}
	sending:
		for {
			select {
			case <-ctx.Done():
				return
			case <-update:
				break sending
			case <-timer.C:
				break sending
			case p := <-h.send:
				if x.Write(routePacket, 0, p) != nil {
					return
				}
			}
		}
	}
}
