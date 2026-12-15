package hub

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/splify2/xsteer/client"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/internal/qos"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/route"
	"github.com/splify2/xsteer/transport"
	"github.com/splify2/xsteer/tun"
	"github.com/splify2/xsteer/wire"
	"github.com/splify2/xsteer/xlink"
)

type packetDevice struct{ in, out chan []byte }

func (d packetDevice) WaitRead(timeout time.Duration) (bool, error) {
	if len(d.in) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	return len(d.in) > 0, nil
}
func (d packetDevice) Read(p []byte) (int, error) {
	select {
	case b := <-d.in:
		return copy(p, b), nil
	default:
		return 0, tun.ErrAgain
	}
}
func (d packetDevice) Write(p []byte) (int, error) {
	if d.out != nil {
		d.out <- append([]byte(nil), p...)
	}
	return len(p), nil
}
func (packetDevice) Name() string     { return "xsmem0" }
func (packetDevice) Flush() error     { return nil }
func (packetDevice) Close() error     { return nil }
func (packetDevice) SetMTU(int) error { return nil }

func TestXTunDatagram(t *testing.T) {
	t.Run("xtun", func(t *testing.T) { testXTunDatagram(t, provider.Tun, 1, "quic") })
	t.Run("xtun+xlink", func(t *testing.T) { testXTunDatagram(t, provider.Tun|provider.Link, 1, "quic") })
}

func TestXTunStriping(t *testing.T) {
	for _, transport := range []string{"tcp", "quic"} {
		t.Run(transport, func(t *testing.T) { t.Parallel(); testXTunDatagram(t, provider.Tun, 4, transport) })
	}
}

func testXTunDatagram(t *testing.T, rights uint16, conns int, mode string) {
	runXTun(t, rights, conns, mode, false)
}

func TestXTunRekey(t *testing.T) {
	t.Run("xtun", func(t *testing.T) { t.Parallel(); runXTun(t, provider.Tun, 1, "quic", true) })
	t.Run("xtun+xlink", func(t *testing.T) { t.Parallel(); runXTun(t, provider.Tun|provider.Link, 1, "quic", true) })
}

func runXTun(t *testing.T, rights uint16, conns int, mode string, rekey bool) {
	timeout := 6 * time.Second
	if conns > 1 {
		timeout = 10 * time.Second
	}
	lifetime := uint64(600)
	if rekey {
		timeout = 12 * time.Second
		lifetime = 20
	}
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	root, issuer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identity := func(role byte) (*conf.Secrets, [32]byte, provider.Trust) {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub := [32]byte(k.PublicKey().Bytes())
		chain, err := (provider.Cert{Role: role, Key: pub, Rights: rights, End: uint64(time.Now().Unix()) + lifetime}).Sign(issuer)
		if err != nil {
			t.Fatal(err)
		}
		return &conf.Secrets{Priv: [32]byte(k.Bytes()), HasPriv: true}, pub, provider.Trust{Root: [32]byte(root), Chain: chain}
	}
	hs, hp, ht := identity(provider.Hub)
	cs, cp, ct := identity(provider.Device)
	var acceptConn func() (net.Conn, error)
	var port int
	if mode == "tcp" {
		ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		deadline, _ := ctx.Deadline()
		ln.SetDeadline(deadline)
		port = ln.Addr().(*net.TCPAddr).Port
		acceptConn = ln.Accept
	} else {
		ln, err := transport.Listen("127.0.0.1:0", 999999)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		port = ln.Addr().(*net.UDPAddr).Port
		acceptConn = func() (net.Conn, error) {
			accept, err := ln.Accept(ctx)
			if err != nil {
				return nil, err
			}
			return accept(ctx)
		}
	}
	d := packetDevice{make(chan []byte, 2), make(chan []byte, 128)}
	hc := &conf.Conf{Provider: true, Trust: ht, Peers: []conf.Peer{{Pub: cp, Allowed: []conf.Allowed{{Net: 0x0a000002, Mask: 0xffffffff, Plen: 32}}}}}
	if conns > 1 {
		hc.Traffic = []qos.Rule{{Protocol: 6, Port: 80, Class: qos.Bulk}, {Protocol: 17, Port: 99, Class: qos.Fast}}
	}
	h := &Hub{opt: Options{Sec: hs, Conf: hc}, router: route.NewRouter(hc.Peers), dev: []tun.Device{d}}
	if conns > 1 {
		h.dev[0] = packetDevice{}
	}
	cc := &conf.Conf{Provider: true, TLSMode: "legacy", Trust: ct, Transport: mode, SNI: "localhost", Peers: []conf.Peer{{Pub: hp, Endpoint: "127.0.0.1", EndpointPort: port}}}
	if rights&provider.Link != 0 {
		hc.LinkKbps, cc.ReceiveKbps = 12000, 24000
		hc.Traffic = []qos.Rule{{Protocol: 17, Port: 99, Class: qos.Fast}}
	}
	finished := make(chan error, 1)
	ready := make(chan *client.Client, 1)
	opt := client.Options{Conf: cc, Sec: cs, Conns: conns, Devs: []tun.Device{d}, Managed: true, NoNetWatch: true, Ready: func(c *client.Client) { ready <- c }}
	if rekey && rights&provider.Link != 0 {
		previous := netip.MustParseAddrPort("192.0.2.1:4455")
		opt.Previous = xlink.Route{Entry: previous, Exit: previous, Transport: 2}
	}
	go func() { finished <- client.Run(ctx, opt) }()
	var accepted int
	serve := func() chan struct{} {
		nc, err := acceptConn()
		accepted++
		if rekey && accepted == 2 && h.slots(0)[0].Load() == nil {
			t.Fatal("исчез действующий слот до начала нового рукопожатия")
		}
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		if rekey {
			// После выхода serveStream виден окончательный результат проверки
			// жетона без чтения состояния незавершённого рукопожатия.
			renewal := accepted == 2
			pending := h.reserveTCP(nc, time.Now())
			if pending == nil {
				nc.Close()
				t.Fatal("не принят канал")
			}
			go func() {
				defer close(done)
				h.serveStream(ctx, nc, pending, 0)
				if pending.valid != renewal {
					t.Errorf("жетон при замене %v, ожидался %v", pending.valid, renewal)
				}
			}()
		} else {
			go func() { defer close(done); h.streamConn(ctx, nc) }()
		}
		return done
	}
	done := serve()
	c := <-ready
	if conns > 1 {
		// Явное число соединений действует до первого пакета TUN.
		closed := []chan struct{}{done}
		for len(closed) < conns {
			closed = append(closed, serve())
		}
		for c.Snapshot("").Conns != conns {
			select {
			case <-ctx.Done():
				t.Fatal("число соединений", c.Snapshot("").Conns)
			case <-time.After(time.Millisecond):
			}
		}
		baseline := make([]uint64, conns)
		for i := range conns {
			for h.slots(0)[i].Load() == nil {
				select {
				case <-ctx.Done():
					t.Fatal("нет пути", i)
				case <-time.After(time.Millisecond):
				}
			}
			s := h.slots(0)[i].Load()
			s.mu.Lock()
			baseline[i] = s.downPkts.Load()
			s.mu.Unlock()
		}
		const burst = 100
		for i := range burst + 1 {
			b := make([]byte, 1200)
			copy(b, []byte{0x45, 0, 4, 176, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0, 80, 0, 5})
			if i == burst {
				b = b[:96]
				b[2], b[3], b[9], b[21] = 0, 96, 17, 99
			}
			b[50] = byte(i)
			h.dispatch(h.pick(0, b), b)
		}
		next := 0
		for range burst + 1 {
			select {
			case b := <-d.out:
				if b[9] == 6 {
					if int(b[50]) != next {
						t.Fatalf("ожидался %d, получен %d", next, b[50])
					}
					next++
				}
			case <-ctx.Done():
				t.Fatal("не доставлено", next)
			}
		}
		if next != burst {
			t.Fatal(next)
		}
		for i, want := range []uint64{1, 34, 33, 33} {
			p := h.slots(0)[i].Load()
			p.mu.Lock()
			count := p.downPkts.Load() - baseline[i]
			p.mu.Unlock()
			// Счётчик включает также короткое эхо пробы MTU.
			if count < want || count > want+1 {
				t.Errorf("путь %d, пакетов %d вместо %d", i, count, want)
			}
		}
		cancel()
		<-finished
		for _, end := range closed {
			<-end
		}
		return
	}
	if conns == 1 && rights == provider.Tun {
		// Только игра на неизвестных портах. Запись в поток хаба всё
		// время занята. Оба конца должны обойти её через DATAGRAM.
		testGame(t, ctx, h, c, d)
	}
	for i, n := range []int{64, 1300, 96} {
		if i == 2 {
			if !rekey {
				// Сигнал платформы при живом UDP не требует нового IK.
				before := h.slots(0)[0].Load()
				c.NetChanged()
				select {
				case <-done:
					t.Fatal("NetChanged разорвал рабочий QUIC")
				case <-time.After(1100 * time.Millisecond):
				}
				if before == nil || h.slots(0)[0].Load() != before {
					t.Fatal("NetChanged сменил слот")
				}
				// Физический обрыв по-прежнему должен привести к
				// автоматическому новому соединению на том же TUN.
				before.nc.Close()
			}
			old := done
			done = serve()
			select {
			case <-old:
			case <-ctx.Done():
				t.Fatal("старая сессия осталась активна")
			}
		}
		packet := make([]byte, n)
		copy(packet, []byte{0x45, 0, byte(n >> 8), byte(n), 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1})
		d.in <- packet
		select {
		case b := <-d.out:
			s := h.pick(0, b)
			if len(b) != n || s == nil || s.packets == nil {
				t.Fatal("не согласован DATAGRAM или изменён размер", len(b))
			}
			if i == 0 && rights&provider.Link == 0 && s.sender.snapshot().Mode != "bbr" {
				t.Fatal("без заявки нужен BBR")
			}
			if i == 0 && rights&provider.Link != 0 {
				if v := s.sender.snapshot(); v.Mode != "brutal" || v.Target != 12000 {
					t.Fatal(v)
				}
				p := make([]byte, 96)
				copy(p, []byte{0x45, 0, 0, 96, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0, 99, 0, 5})
				func() {
					s.mu.Lock()
					defer s.mu.Unlock()
					h.dispatch(s, p)
					select {
					case datagram := <-d.out:
						if string(datagram) != string(p) || s.sender.snapshot().Mode != "bbr" {
							t.Fatal("не снят темп Brutal для DATAGRAM")
						}
					case <-time.After(time.Second):
						t.Fatal("DATAGRAM завис за блокировкой bulk")
					}
				}()
			}
		case err := <-finished:
			t.Fatal(err)
		case <-ctx.Done():
			t.Fatal("не доставлен пакет", n)
		}
	}
	if rights&provider.Link != 0 {
		// В первом отчёте после замены IK ещё возможна доля 1/2.
		// Хаб расширяет долю на ближайшем секундном такте, затем
		// результат виден клиенту в следующем двухсекундном отчёте.
		restoreBy := time.Now().Add(4 * time.Second)
		for {
			if paths := c.Snapshot(d.Name()).Paths; len(paths) > 0 {
				v := paths[0].Peer.Delivery
				if v.Mode != "brutal" || v.Requested != 24000 {
					t.Fatal("нет телеметрии xlink", v)
				} else if local := paths[0].Local.Delivery; local != v {
					t.Fatal("режим доставки в состоянии", local, v)
				}
				if v.Target == 12000 {
					break
				}
				if !rekey || v.Target != 6000 || time.Now().After(restoreBy) {
					t.Fatal("не восстановлена доля хаба после замены канала", v)
				}
			}
			select {
			case <-ctx.Done():
				t.Fatal("нет отчёта xlink после переподключения с DATAGRAM")
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	if rekey && rights&provider.Link != 0 {
		events := h.paths.book.History()[xlink.ID{Key: cp}]
		if len(events) != 1 || events[0].Reason != xlink.Manual || len(c.StateNow().Switches) != 1 {
			t.Errorf("история после смены ключа: %v", events)
		}
	}
	cancel()
	<-finished
	<-done
}

func TestSilentStream(t *testing.T) {
	h := new(Hub)
	a, b := &session{st: new(wire.Stream), out: qos.NewQueue(), classes: true}, &session{st: new(wire.Stream), out: qos.NewQueue(), classes: true}
	h.opt.Conf = &conf.Conf{Provider: true, Traffic: []qos.Rule{{Protocol: 6, Port: 80, Class: qos.Bulk}}}
	h.slots(0)[0].Store(a)
	h.slots(0)[1].Store(b)
	b.lastAuth.Store(nowMS())
	a.lastAuth.Store(nowMS() - streamSilentMS - 1)
	p := make([]byte, 80)
	p[0], p[9], p[21] = 0x45, 6, 80
	if h.pick(0, p) != b {
		t.Fatal("выбран молчащий путь")
	}
	h.dispatch(a, p)
	ctx, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	var sent bool
	b.out.Run(ctx, &h.qstats, func(pkt *qos.Packet) error { sent = pkt.TCP() && len(pkt.Data()) == len(p); stop(); return nil }, func() { t.Fatal("потеря") })
	if !sent {
		t.Fatal("единственный живой путь должен получать TCP без нумерации")
	}
	b.lastAuth.Store(nowMS() - streamSilentMS - 1)
	if h.pick(0, p) != nil {
		t.Fatal("нет живых путей")
	}
	a.lastAuth.Store(nowMS())
	if h.pick(0, p) != a {
		t.Fatal("путь не восстановился")
	}
}

func testGame(t *testing.T, ctx context.Context, h *Hub, c *client.Client, d packetDevice) {
	t.Helper()
	up := make([]byte, 128)
	copy(up, []byte{0x45, 0, 0, 128, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1, 0xaf, 0xc9, 0xa8, 0x77, 0, 108})
	down := bytes.Clone(up)
	down[15], down[19] = 1, 2
	down[20], down[21], down[22], down[23] = up[22], up[23], up[20], up[21]
	receive := func(p []byte) {
		select {
		case b := <-d.out:
			if !bytes.Equal(b, p) {
				t.Fatal("данные игры изменились")
			}
		case <-ctx.Done():
			t.Fatal("игра ждёт поток")
		}
	}
	// Первая передача активирует сеанс с измерениями на хабе.
	d.in <- up
	receive(up)
	s := h.slots(0)[0].Load()
	if s == nil || s.packets == nil {
		t.Fatal("нет DATAGRAM")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Вызвать пробу при занятом писателе. Ожидание ответа на неё
	// не должно блокировать игровые DATAGRAM в любом направлении.
	c.NetChanged()
	ticker := time.NewTicker(time.Second / 64)
	defer ticker.Stop()
	for range 16 {
		<-ticker.C
		d.in <- up
		receive(up)
		h.dispatch(s, down)
		receive(down)
	}
	for _, v := range []qos.Stats{h.flows.Snapshot(time.Now(), &h.qstats), c.Snapshot("").Classes} {
		if v.Fast != 1 || v.Normal+v.Bulk != 0 || v.QueueUS == 0 {
			t.Fatal(v)
		}
	}
	if sent, received := s.packets.Bytes(); sent < 16*128 || received < 17*128 {
		t.Fatal(sent, received)
	}
}
