//go:build xtunbench

package hub

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/splify2/xsteer/client"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/internal/qos"
	"github.com/splify2/xsteer/transport"
	"github.com/splify2/xsteer/tun"
	"github.com/splify2/xsteer/xlink"
)

// Один двусторонний TCP-сокет поверх xtun от начала до конца.
// Эмулируется только счётчик потерь старого внешнего соединения.
func TestTCPAcrossRelay(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	a, b, d, sk := network(t)
	dir := t.TempDir()
	exit, entry := meshHub(a, d, dir), meshHub(b, d, dir)
	serverIP := [4]byte{10, 77, 0, 2}
	cs, cd := newBenchStack(t, ctx, [4]byte{10, 77, 0, 1}, 1439, 4<<20, true, nil)
	hs, hd := newBenchStack(t, ctx, serverIP, 1439, 4<<20, false, nil)
	exit.dev = shareDevs([]tun.Device{hd})
	q, err := transport.Listen("127.0.0.1:0", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	addr := q.Addr().(*net.UDPAddr).AddrPort()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	via := l.Addr().(*net.TCPAddr).AddrPort()
	list := xlink.Directory{Start: uint64(time.Now().Unix()) - 1, End: uint64(time.Now().Unix()) + 300, Nodes: []xlink.Node{{Key: a.pub, Addr: addr, Modes: 2}, {Key: b.pub, Addr: via, Modes: 1}}}
	raw, err := list.Sign(sk)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(dir+"/nodes.xsn", raw, 0600); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	defer func() { cancel(); l.Close(); q.Close(); wg.Wait() }()
	wg.Go(func() { w := &worker{h: exit, dev: hd}; w.tunLoop(ctx) })
	wg.Go(func() {
		for {
			accept, e := q.Accept(ctx)
			if e != nil {
				return
			}
			wg.Go(func() {
				if nc, e := accept(ctx); e == nil {
					exit.streamConn(ctx, &policer{Conn: nc})
				}
			})
		}
	})
	wg.Go(func() {
		for {
			nc, e := l.Accept()
			if e != nil {
				return
			}
			wg.Go(func() { entry.streamConn(ctx, nc) })
		}
	})
	tcpAddr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(serverIP), Port: 5201}
	ln, err := gonet.ListenTCP(hs, tcpAddr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	wg.Go(func() {
		socket, e := ln.Accept()
		if e != nil {
			return
		}
		defer socket.Close()
		stop := context.AfterFunc(ctx, func() { socket.Close() })
		defer stop()
		_, _ = io.Copy(socket, socket)
	})
	cfg := &conf.Conf{Provider: true, TLSMode: "legacy", Trust: d.trust, Transport: "auto", SNI: "localhost", Peers: []conf.Peer{{Pub: a.pub, Endpoint: "127.0.0.1", EndpointPort: int(addr.Port())}}, Traffic: []qos.Rule{{Protocol: 6, Port: 5201, Class: qos.Fast}}}
	ready := make(chan *client.Client, 1)
	wg.Go(func() {
		_ = client.Run(ctx, client.Options{Managed: true, NoNetWatch: true, Conns: 1, Conf: cfg, Sec: &conf.Secrets{Priv: d.priv, HasPriv: true}, Devs: []tun.Device{cd}, Ready: func(v *client.Client) { ready <- v }})
	})
	var live *client.Client
	select {
	case live = <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("нет клиента")
	}
	for !live.StateNow().Up && ctx.Err() == nil {
		time.Sleep(10 * time.Millisecond)
	}
	socket, err := gonet.DialContextTCP(ctx, cs, tcpAddr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	data, echo := make([]byte, 1024), make([]byte, 1024)
	start := time.Now()
	var longest time.Duration
	var after int
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for i := 1; ; i++ {
		select {
		case <-ctx.Done():
			t.Fatal("не сменился путь", live.StateNow())
		case <-tick.C:
		}
		binary.BigEndian.PutUint64(data, uint64(i))
		began := time.Now()
		socket.SetDeadline(began.Add(4 * time.Second))
		if _, err = socket.Write(data); err != nil {
			t.Fatal(i, err)
		}
		if _, err = io.ReadFull(socket, echo); err != nil || !bytes.Equal(data, echo) {
			t.Fatal(i, err)
		}
		longest = max(longest, time.Since(began))
		if i%10 != 0 {
			continue
		}
		s := live.StateNow()
		if len(s.Switches) == 0 {
			continue
		}
		if len(s.Switches) != 1 || s.Route.Entry != via || s.Route.Exit != addr || s.Switches[0].Reason != xlink.Loss || s.Classes.Fast == 0 {
			t.Fatal(s)
		}
		if after == 0 {
			after = i
		}
		if i-after >= 200 {
			t.Logf("%d ответов до и %d после, время %v, максимум %v, повторов TCP %d", after, i-after, time.Since(start), longest, cd.repeat.Load())
			return
		}
	}
}
