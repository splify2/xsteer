package appvpn

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/splify2/xsteer/tun"
)

type Options struct {
	BlockDoH   bool
	Rules      Rules
	Address    netip.Addr
	Node       netip.AddrPort
	AllowNode  func(netip.AddrPort) bool
	SystemHost string
	Query      func(context.Context, []byte) []byte
	Guard      func(bool) error
	Fail       func(error)
}

// Open вызывается службой один раз на всё время жизни профиля. При
// переподключении остаются открыты и перехват, и прямой путь остальных.
func Open(parent context.Context, dev tun.Device, opt Options) (*Device, func(), error) {
	drv, err := load()
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	d := newDevice(dev, opt.Address)
	d.guard, d.send, d.fail = opt.Guard, drv.inject, opt.Fail
	d.table.BlockDoH = opt.BlockDoH
	stopDNS, err := d.startTCPDNS(ctx, opt.Query)
	if err != nil {
		cancel()
		drv.release()
		return nil, nil, err
	}
	self := uint32(os.Getpid())
	observe := func(e Event) {
		if e.Local.Port() == 0 || e.Remote.Port() == 0 && e.Proto != UDP {
			return
		}
		action := Drop
		if !e.Closed && e.Remote.Port() != 0 {
			if e.PID == self {
				if e.Remote == opt.Node || opt.AllowNode != nil && opt.AllowNode(e.Remote) {
					action = Direct
				}
			} else if e.Remote.Port() == 53 && opt.Rules.Mode == Except {
				if p, ok := process(e.PID); ok && strings.EqualFold(p.Path, opt.SystemHost) {
					action = Direct
				} else {
					action = opt.Rules.Route(e.PID, process)
				}
			} else if e.Proto == UDP && e.Local.Port() == 68 && e.Remote.Port() == 67 && e.Local.Addr().Is4() {
				// Исключение DHCP не должно открывать произвольный UDP-сокет.
				if p, ok := process(e.PID); ok && strings.EqualFold(p.Path, opt.SystemHost) {
					action = Direct
				}
			} else {
				action = opt.Rules.Route(e.PID, process)
			}
		}
		d.table.Observe(e, action, time.Now())
	}
	var wg sync.WaitGroup
	// Если один из читателей завершится, служба установит защиту WFP
	// до освобождения последнего дескриптора.
	reader := func(h uintptr, read func(*batch, int) error) {
		wg.Go(func() {
			var b batch
			if h == drv.network {
				b.data = make([]byte, 256<<10)
			}
			for {
				n, err := drv.receive(h, &b)
				if err == nil {
					err = read(&b, n)
				}
				if err != nil {
					if ctx.Err() == nil {
						opt.Fail(err)
					}
					return
				}
			}
		})
	}
	events := func(b *batch, n int) error {
		for i := range n {
			if e, ok := b.addrs[i].flow(); ok {
				observe(e)
			}
		}
		return nil
	}
	reader(drv.sockets, events)
	reader(drv.flows, events)
	var sockets sockets
	resolve := func(k Key, stamp int64) {
		// Подтверждаем владельца при гонке SYN с событием и при старте
		// поверх работающих приложений. При ошибке пакет остаётся закрытым.
		if pid := sockets.lookup(k); pid != 0 {
			observe(Event{Key: k, Stamp: stamp, PID: pid})
		}
	}
	dns := make(chan dnsRequest, 64)
	reader(drv.network, func(b *batch, n int) error { return d.dispatch(b, n, resolve, dns) })
	wg.Go(func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				d.table.Sweep(now)
			}
		}
	})
	wg.Go(func() {
		b := batch{data: make([]byte, 4096+28)}
		for {
			select {
			case <-ctx.Done():
				return
			case req := <-dns:
				if d.state.Load() != req.state {
					continue
				}
				answer := opt.Query(ctx, req.query[:req.n])
				action, _ := d.table.Lookup(req.key, req.stamp)
				if action != Tunnel || d.state.Load() != req.state {
					continue
				}
				if n := req.reply(&b, answer); n != 0 {
					if err := drv.inject(&b, n, 1); err != nil && !errors.Is(err, context.Canceled) {
						opt.Fail(err)
						return
					}
				}
			}
		}
	})
	return d, func() {
		cancel()
		drv.stop()
		wg.Wait()
		stopDNS()
		drv.release()
	}, nil
}
