//go:build !windows

package hub

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/splify2/xsteer/client"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/transport"
	"github.com/splify2/xsteer/tun"
	"github.com/splify2/xsteer/xlink"
)

// Локальная линия с задержкой в обе стороны. Один клиент на порт.
// Пакеты QUIC, таймеры, сертификаты и смена каталога настоящие.
func delayedHub(t *testing.T, ctx context.Context, wg *sync.WaitGroup, h *Hub, rtt *atomic.Int64) (netip.AddrPort, netip.AddrPort) {
	q, e := transport.Listen("127.0.0.1:0", 0)
	if e != nil {
		t.Fatal(e)
	}
	relay, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	context.AfterFunc(ctx, func() { relay.Close(); q.Close() })
	wg.Go(func() {
		for {
			accept, err := q.Accept(ctx)
			if err != nil {
				return
			}
			wg.Go(func() {
				if nc, err := accept(ctx); err == nil {
					h.streamConn(ctx, nc)
				}
			})
		}
	})
	dst := q.Addr().(*net.UDPAddr).AddrPort()
	wg.Go(func() {
		var remote netip.AddrPort
		for {
			packet := make([]byte, 65535)
			n, from, err := relay.ReadFromUDPAddrPort(packet)
			if err != nil {
				return
			}
			to := dst
			if from == dst {
				to = remote
			} else {
				remote = from
			}
			wg.Go(func() { time.Sleep(time.Duration(rtt.Load()) / 2); relay.WriteToUDPAddrPort(packet[:n], to) })
		}
	})
	return relay.LocalAddr().(*net.UDPAddr).AddrPort(), dst
}

func TestIdleRoutingSoak(t *testing.T) {
	if os.Getenv("XSTEER_ROUTING_SOAK") != "1" {
		t.Skip("XSTEER_ROUTING_SOAK=1, запуск с -timeout 35m")
	}
	benchRouting(t, false)
}

func TestLatencyRoutingBench(t *testing.T) {
	if os.Getenv("XSTEER_ROUTING_LATENCY") != "1" {
		t.Skip("XSTEER_ROUTING_LATENCY=1, около четырёх минут")
	}
	benchRouting(t, true)
}

func benchRouting(t *testing.T, degradation bool) {
	a, b, d, sk := network(t)
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := [32]byte(key.PublicKey().Bytes())
	start := uint64(time.Now().Unix()) - 1
	cert, err := (provider.Cert{Role: provider.Hub, Key: pub, Rights: 3, Start: start, End: start + 3600}).Sign(sk)
	if err != nil {
		t.Fatal(err)
	}
	c := identity{[32]byte(key.Bytes()), pub, provider.Trust{Root: a.trust.Root, Chain: cert}}
	dir, backend := t.TempDir(), t.TempDir()
	var delay [3]atomic.Int64
	var exit netip.AddrPort
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	list := xlink.Directory{Start: start, End: start + 3600}
	for i, s := range []identity{a, b, c} {
		root := dir
		if i != 0 {
			root = backend
		}
		h := meshHub(s, d, root)
		h.opt.Conf.LinkKbps = []uint32{40000, 120000, 240000}[i]
		delay[i].Store(int64([]time.Duration{30, 80, 150}[i] * time.Millisecond))
		addr, direct := delayedHub(t, ctx, &wg, h, &delay[i])
		if i == 0 {
			exit = direct
		}
		list.Nodes = append(list.Nodes, xlink.Node{Key: s.pub, Addr: addr, Modes: 2, Rate: h.opt.Conf.LinkKbps})
	}
	update := func(i int) {
		list.Nodes[1].Rate = uint32(10000 + i*500)
		list.Nodes[0].Load = byte(i % 100)
		raw, e := list.Sign(sk)
		if e != nil {
			t.Fatal(e)
		}
		if os.WriteFile(dir+"/next", raw, 0600) != nil || os.Rename(dir+"/next", dir+"/nodes.xsn") != nil {
			t.Fatal("каталог")
		}
	}
	// Задержка доступа к A не относится к межсерверному звену B–A.
	inner := list
	inner.Nodes = slices.Clone(list.Nodes)
	inner.Nodes[0].Addr = exit
	raw, e := inner.Sign(sk)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(backend+"/nodes.xsn", raw, 0600); e != nil {
		t.Fatal(e)
	}
	update(0)
	cfg := &conf.Conf{Provider: true, TLSMode: "legacy", Trust: d.trust, Transport: "auto", SNI: "localhost", Peers: []conf.Peer{{Pub: a.pub, Endpoint: "127.0.0.1", EndpointPort: int(list.Nodes[0].Addr.Port())}}}
	var sessions atomic.Int32
	ready := make(chan *client.Client, 1)
	opt := client.Options{Managed: true, NoNetWatch: true, Conns: 1, Devs: []tun.Device{&devicePair{}}, Conf: cfg, Sec: &conf.Secrets{Priv: d.priv, HasPriv: true}, Ready: func(v *client.Client) { ready <- v }, Negotiated: func(client.StreamInfo) { sessions.Add(1) }}
	done := make(chan error, 1)
	wg.Go(func() { done <- client.Run(ctx, opt) })
	var live *client.Client
	select {
	case live = <-ready:
	case e := <-done:
		t.Fatal(e)
	}
	var delays []uint32
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	if degradation {
		var moved int
		for sec := 2; sec <= 240; sec += 2 {
			select {
			case <-tick.C:
			case e := <-done:
				t.Fatal(e)
			}
			st := live.StateNow()
			if !st.Up {
				t.Fatal("разрыв", sec)
			}
			if sec%10 == 0 {
				t.Log(sec, st.Route)
			}
			if len(st.Switches) > moved {
				ev := st.Switches[moved]
				t.Log(sec, ev)
				if ev.Reason != xlink.Delay || moved > 1 || moved == 0 && (sec < 100 || sec > 144 || ev.To.Entry != list.Nodes[1].Addr) || moved == 1 && (sec < 192 || ev.To.Entry != list.Nodes[0].Addr || ev.At-st.Switches[0].At < 60000) {
					t.Fatal(sec, ev)
				}
				moved++
			}
			switch sec {
			case 20, 70:
				delay[0].Store(int64(220 * time.Millisecond))
			case 44, 144:
				delay[0].Store(int64(30 * time.Millisecond))
			case 162:
				delay[1].Store(int64(240 * time.Millisecond))
			}
		}
		if moved != 2 || sessions.Load() != 3 {
			t.Fatal(moved, sessions.Load())
		}
		return
	}
	for i := 1; i <= 900; i++ {
		select {
		case <-tick.C:
		case e := <-done:
			t.Fatal(e)
		}
		st := live.StateNow()
		if len(st.Switches) != 0 || !st.Up || st.Route.Entry != list.Nodes[0].Addr {
			t.Fatal(i, st)
		}
		if st.Route.RTT > 0 {
			delays = append(delays, st.Route.RTT)
		}
		if i%15 == 0 {
			update(i)
		}
		if i%150 == 0 {
			t.Logf("%d мин, RTT %d мкс, соединений %d, переключений %d", i/30, st.Route.RTT, sessions.Load(), len(st.Switches))
		}
	}
	if sessions.Load() != 1 || len(delays) < 890 {
		t.Fatal(sessions.Load(), len(delays))
	}
	slices.Sort(delays)
	t.Logf("p95 %d мкс, %d наблюдений", delays[(len(delays)*95-1)/100], len(delays))
}
