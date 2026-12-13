package hub

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"github.com/splify2/xsteer/client"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/internal/qos"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/route"
	"github.com/splify2/xsteer/transport"
	"github.com/splify2/xsteer/tun"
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
	timeout := 6 * time.Second
	if conns > 1 {
		timeout = 65 * time.Second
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
		chain, err := (provider.Cert{Role: role, Key: pub, Rights: rights, End: uint64(time.Now().Unix()) + 600}).Sign(issuer)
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
	go func() {
		finished <- client.Run(ctx, client.Options{Conf: cc, Sec: cs, Devs: []tun.Device{d}, Managed: true, NoNetWatch: true, Ready: func(c *client.Client) { ready <- c }})
	}()
	serve := func() chan struct{} {
		nc, err := acceptConn()
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { defer close(done); h.streamConn(ctx, nc) }()
		return done
	}
	done := serve()
	c := <-ready
	if conns > 1 {
		// Клиент начинает с одного соединения. Создаём полку обычным
		// трафиком, не подменяя число подключений у планировщика.
		load, stopLoad := context.WithCancel(ctx)
		defer stopLoad()
		go func() {
			tick := time.NewTicker(10 * time.Millisecond)
			defer tick.Stop()
			b := make([]byte, 1200)
			copy(b, []byte{0x45, 0, 4, 176, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1, 0, 55, 0, 56})
			for {
				select {
				case <-load.Done():
					return
				case <-tick.C:
					select {
					case d.in <- b:
					case <-load.Done():
						return
					}
				}
			}
		}()
		closed := []chan struct{}{done}
		for len(closed) < conns {
			closed = append(closed, serve())
		}
		stopLoad()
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
	for i, n := range []int{64, 1300, 96} {
		if i == 2 {
			c.NetChanged()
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
		for {
			if paths := c.Snapshot(d.Name()).Paths; len(paths) > 0 {
				if v := paths[0].Peer.Delivery; v.Mode != "brutal" || v.Target != 12000 || v.Requested != 24000 {
					t.Fatal("нет телеметрии xlink", v)
				}
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal("нет отчёта xlink после переподключения с DATAGRAM")
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	cancel()
	<-finished
	<-done
}
