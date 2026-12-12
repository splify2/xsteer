package appvpn

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
)

// Этот адрес существует только внутри изолированного стека. Сокета ОС
// и маршрута к нему нет. TCP собирает поток, включая повторные сегменты.
var dnsEndpoint = netip.MustParseAddrPort("192.0.2.53:53")

func dnsStack(addr netip.Addr) (*stack.Stack, *channel.Endpoint, error) {
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}})
	link := channel.New(128, 1280, "")
	if e := s.CreateNIC(1, link); e != nil {
		s.Destroy()
		return nil, nil, fmt.Errorf("xdns NIC: %s", e)
	}
	a := tcpip.AddrFrom4(addr.As4())
	if e := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: a.WithPrefix()}, stack.AddressProperties{}); e != nil {
		s.Destroy()
		return nil, nil, fmt.Errorf("xdns IP: %s", e)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	return s, link, nil
}

func injectTCP(link *channel.Endpoint, p []byte) {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(bytes.Clone(p))})
	link.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
}

func (d *Device) startTCPDNS(parent context.Context, query func(context.Context, []byte) []byte) (func(), error) {
	s, link, err := dnsStack(dnsEndpoint.Addr())
	if err != nil {
		return nil, err
	}
	ln, err := gonet.ListenTCP(s, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(dnsEndpoint.Addr().As4()), Port: 53}, ipv4.ProtocolNumber)
	if err != nil {
		s.Destroy()
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	d.tcpDNS = func(p []byte) { injectTCP(link, p) }
	var wg sync.WaitGroup
	wg.Go(func() {
		slots := make(chan struct{}, 32)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case slots <- struct{}{}:
				wg.Go(func() { defer func() { <-slots }(); d.serveDNS(ctx, conn, query) })
			default:
				conn.Close()
			}
		}
	})
	wg.Go(func() {
		for {
			pkt := link.ReadContext(ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			pkt.DecRef()
			p := view.AsSlice()
			if iface, ok := d.table.dnsReply(p, time.Now()); ok && uint16(d.state.Load()) != 0 {
				b := batch{data: p}
				b.addrs[0] = incoming(iface, TCP)
				if err := d.send(&b, len(p), 1); err != nil && ctx.Err() == nil {
					d.fail(err)
				}
			}
			view.Release()
		}
	})
	return func() { cancel(); ln.Close(); wg.Wait(); s.Destroy(); link.Close() }, nil
}

func (d *Device) serveDNS(ctx context.Context, c net.Conn, query func(context.Context, []byte) []byte) {
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	state := d.state.Load()
	var buf [4098]byte
	for uint16(state) != 0 && ctx.Err() == nil && d.state.Load() == state {
		c.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(c, buf[:2]); err != nil {
			return
		}
		n := int(be.Uint16(buf[:]))
		if n < 12 || n > 4096 {
			return
		}
		if _, err := io.ReadFull(c, buf[2:2+n]); err != nil || state != d.state.Load() {
			return
		}
		ans := query(ctx, buf[2:2+n])
		if len(ans) < 12 || len(ans) > 4096 || state != d.state.Load() {
			return
		}
		be.PutUint16(buf[:], uint16(len(ans)))
		copy(buf[2:], ans)
		if _, err := c.Write(buf[:2+len(ans)]); err != nil {
			return
		}
	}
}
