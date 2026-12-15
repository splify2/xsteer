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
	"github.com/splify2/xsteer/internal/qos"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/route"
	"github.com/splify2/xsteer/transport"
	"github.com/splify2/xsteer/tun"
	"github.com/splify2/xsteer/xlink"
)

type testLine struct {
	rtt        atomic.Int64
	drop       atomic.Bool
	sent, lost atomic.Uint64
}

// Локальная линия с задержкой в обе стороны. Один клиент на порт.
// Пакеты QUIC, таймеры, сертификаты и смена каталога настоящие.
func delayedHub(t *testing.T, ctx context.Context, wg *sync.WaitGroup, h *Hub, line *testLine) (netip.AddrPort, netip.AddrPort) {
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
	// Одинаковая задержка у серии пакетов не должна вносить случайную
	// перестановку и потери при одновременном пробуждении таймеров.
	type datagram struct {
		at      time.Time
		to      netip.AddrPort
		payload []byte
	}
	pending := make(chan datagram, 256)
	wg.Go(func() {
		for d := range pending {
			time.Sleep(time.Until(d.at))
			if ctx.Err() != nil {
				return
			}
			if _, err := relay.WriteToUDPAddrPort(d.payload, d.to); err != nil && ctx.Err() == nil {
				t.Error(err)
			}
		}
	})
	wg.Go(func() {
		defer close(pending)
		var remote netip.AddrPort
		packet := make([]byte, 65535)
		for {
			n, from, err := relay.ReadFromUDPAddrPort(packet)
			if err != nil {
				return
			}
			to := dst
			if from == dst {
				to = remote
			} else {
				remote = from
				if line.drop.Load() && line.sent.Add(1)%20 == 0 {
					line.lost.Add(1)
					continue
				}
			}
			arrival := time.Now().Add(time.Duration(line.rtt.Load()) / 2)
			select {
			case pending <- datagram{arrival, to, slices.Clone(packet[:n])}:
			case <-ctx.Done():
				return
			}
		}
	})
	return relay.LocalAddr().(*net.UDPAddr).AddrPort(), dst
}

func TestIdleRoutingSoak(t *testing.T) {
	if os.Getenv("XSTEER_ROUTING_SOAK") != "1" {
		t.Skip("XSTEER_ROUTING_SOAK=1, запуск с -timeout 35m")
	}
	benchRouting(t, "idle")
}

func TestLatencyRoutingBench(t *testing.T) {
	if os.Getenv("XSTEER_ROUTING_LATENCY") != "1" {
		t.Skip("XSTEER_ROUTING_LATENCY=1, около четырёх минут")
	}
	t.Parallel()
	benchRouting(t, "delay")
}

func TestLossRoutingBench(t *testing.T) {
	if os.Getenv("XSTEER_ROUTING_DROP") != "1" {
		t.Skip("XSTEER_ROUTING_DROP=1, около двух минут")
	}
	t.Parallel()
	benchRouting(t, "loss")
}

func TestBusyRoutingBench(t *testing.T) {
	if os.Getenv("XSTEER_ROUTING_BUSY") != "1" {
		t.Skip("XSTEER_ROUTING_BUSY=1, полторы минуты")
	}
	t.Parallel()
	benchRouting(t, "busy")
}

func benchRouting(t *testing.T, scenario string) {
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
	var lines [3]testLine
	sink := new(flowSink)
	var guest identity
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
		lines[i].rtt.Store(int64([]time.Duration{30, 80, 150}[i] * time.Millisecond))
		if i == 0 && scenario == "busy" {
			key, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			pub := [32]byte(key.PublicKey().Bytes())
			cert, err := (provider.Cert{Role: provider.Device, Key: pub, Rights: 3, Start: start, End: start + 3600}).Sign(sk)
			if err != nil {
				t.Fatal(err)
			}
			guest = identity{[32]byte(key.Bytes()), pub, provider.Trust{Root: a.trust.Root, Chain: cert}}
			// pacedDevice шлёт с .1, поэтому .3 оставляем холостому клиенту.
			cfg := h.opt.Conf
			cfg.Peers[0].Allowed[0].Net = 0x0a4d0003
			cfg.Peers = append(cfg.Peers, conf.Peer{Pub: pub, Allowed: []conf.Allowed{{Net: 0x0a4d0001, Mask: 0xffffffff, Plen: 32}}})
			cfg.LinkKbps = 3000
			h.router = route.NewRouter(cfg.Peers)
		}
		if i == 0 && (scenario == "loss" || scenario == "busy") {
			h.dev = []tun.Device{sink}
		}
		addr, direct := delayedHub(t, ctx, &wg, h, &lines[i])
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
	var sessions, renewals atomic.Int32
	ready := make(chan *client.Client, 1)
	opt := client.Options{Managed: true, NoNetWatch: true, Conns: 1, Devs: []tun.Device{&devicePair{}}, Conf: cfg, Sec: &conf.Secrets{Priv: d.priv, HasPriv: true}, Ready: func(v *client.Client) { ready <- v }, Negotiated: func(info client.StreamInfo) {
		if info.Rekey {
			renewals.Add(1)
		} else {
			sessions.Add(1)
		}
	}}
	if scenario == "loss" {
		cfg.Traffic = []qos.Rule{{Protocol: 17, Port: 1025, Class: qos.Fast}}
		opt.Devs = []tun.Device{&pacedDevice{}}
	}
	done := make(chan error, 2)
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
	if scenario == "busy" {
		foreign, stop := context.WithCancel(ctx)
		defer stop()
		other := &conf.Conf{Provider: true, TLSMode: "legacy", Trust: guest.trust, Transport: "quic", SNI: "localhost", Peers: []conf.Peer{{Pub: a.pub, Endpoint: "127.0.0.1", EndpointPort: int(exit.Port())}}}
		wg.Go(func() {
			done <- client.Run(foreign, client.Options{Managed: true, NoNetWatch: true, Conns: 1, Devs: []tun.Device{&pacedDevice{}}, Conf: other, Sec: &conf.Secrets{Priv: guest.priv, HasPriv: true}})
		})
		var occupied int
		for sec := 2; sec <= 90; sec += 2 {
			<-tick.C
			st := live.StateNow()
			if !st.Up || len(st.Switches) != 0 || sessions.Load() != 1 {
				t.Fatal(sec, st.Switches, sessions.Load())
			}
			if sec == 12 {
				lines[0].rtt.Store(int64(220 * time.Millisecond))
			}
			if sec == 70 {
				lines[0].rtt.Store(int64(30 * time.Millisecond))
				stop()
			}
			if len(st.Paths) == 0 {
				continue
			}
			r := st.Paths[0]
			if sec%10 == 0 {
				t.Log(sec, st.Route, "Busy", r.Peer.Busy)
			}
			if r.Local.Class == xlink.Congestion || r.Local.Rate >= 32 {
				t.Fatal(sec, r.Local)
			}
			if r.Peer.Busy > 750 && r.Local.RTT >= 180000 {
				occupied++
			}
			if sec >= 82 && r.Peer.Busy != 0 {
				t.Fatal("не снята занятость", r.Peer.Busy)
			}
		}
		t.Log("замеров с высокой задержкой и чужой нагрузкой", occupied, "пакетов второго клиента", sink.packets.Load())
		if occupied < 22 || sink.packets.Load() < 5000 {
			t.Fatal(occupied, sink.packets.Load())
		}
		return
	}
	if scenario == "loss" {
		var switched int
		var packets uint64
		for sec := 2; sec <= 120; sec += 2 {
			select {
			case <-tick.C:
			case e := <-done:
				t.Fatal(e)
			}
			st := live.StateNow()
			if !st.Up || st.Classes.Fast == 0 {
				t.Fatal(sec, "нет активного xlossless", st.Route, st.Classes)
			}
			if sec%10 == 0 {
				t.Log(sec, st.Route)
			}
			if sec == 40 {
				lines[0].drop.Store(true)
			}
			if len(st.Switches) > 0 {
				e := st.Switches[0]
				if len(st.Switches) != 1 || sec < 70 || e.Reason != xlink.Loss || e.From.Loss < 20 || e.To.Entry != list.Nodes[1].Addr || e.To.Exit != list.Nodes[0].Addr {
					t.Fatal(sec, e)
				}
				if switched == 0 {
					t.Log(sec, e)
					switched, packets = sec, sink.packets.Load()
				}
			}
		}
		total, lost := lines[0].sent.Load(), lines[0].lost.Load()
		t.Logf("внешних пакетов %d, отброшено %d, доставлено после перехода %d", total, lost, sink.packets.Load()-packets)
		if switched == 0 || sessions.Load() != 2 || lost != total/20 || packets == 0 || sink.packets.Load() <= packets+100 {
			t.Fatal(switched, sessions.Load(), total, lost, packets)
		}
		return
	}
	if scenario == "delay" {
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
				lines[0].rtt.Store(int64(220 * time.Millisecond))
			case 44, 144:
				lines[0].rtt.Store(int64(30 * time.Millisecond))
			case 162:
				lines[1].rtt.Store(int64(240 * time.Millisecond))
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
			t.Logf("%d мин, RTT %d мкс, соединений %d, смен ключей %d, переключений %d", i/30, st.Route.RTT, sessions.Load(), renewals.Load(), len(st.Switches))
		}
	}
	if renewals.Load() != 14 {
		t.Fatal("ожидалось 14 плановых обновлений IK", renewals.Load())
	}
	if sessions.Load() != 1 || len(delays) < 890 {
		t.Fatal(sessions.Load(), len(delays))
	}
	slices.Sort(delays)
	t.Logf("p95 %d мкс, %d наблюдений", delays[(len(delays)*95-1)/100], len(delays))
}
