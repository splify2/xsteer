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
	d.out <- append([]byte(nil), p...)
	return len(p), nil
}
func (packetDevice) Name() string     { return "xsmem0" }
func (packetDevice) Flush() error     { return nil }
func (packetDevice) Close() error     { return nil }
func (packetDevice) SetMTU(int) error { return nil }

func TestXTunDatagram(t *testing.T) {
	t.Run("xtun", func(t *testing.T) { testXTunDatagram(t, provider.Tun) })
	t.Run("xtun+xlink", func(t *testing.T) { testXTunDatagram(t, provider.Tun|provider.Link) })
}

func testXTunDatagram(t *testing.T, rights uint16) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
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
	ln, err := transport.Listen("127.0.0.1:0", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	d := packetDevice{make(chan []byte, 2), make(chan []byte, 2)}
	hc := &conf.Conf{Provider: true, Trust: ht, Peers: []conf.Peer{{Pub: cp, Allowed: []conf.Allowed{{Net: 0x0a000002, Mask: 0xffffffff, Plen: 32}}}}}
	h := &Hub{opt: Options{Sec: hs, Conf: hc}, router: route.NewRouter(hc.Peers), dev: []tun.Device{d}}
	cc := &conf.Conf{Provider: true, TLSMode: "legacy", Trust: ct, Transport: "quic", SNI: "localhost", Peers: []conf.Peer{{Pub: hp, Endpoint: "127.0.0.1", EndpointPort: ln.Addr().(*net.UDPAddr).Port}}}
	finished := make(chan error, 1)
	ready := make(chan *client.Client, 1)
	go func() {
		finished <- client.Run(ctx, client.Options{Conf: cc, Sec: cs, Devs: []tun.Device{d}, Conns: 1, Managed: true, NoNetWatch: true, Ready: func(c *client.Client) { ready <- c }})
	}()
	serve := func() chan struct{} {
		accept, err := ln.Accept(ctx)
		if err != nil {
			t.Fatal(err)
		}
		nc, err := accept(ctx)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { defer close(done); h.streamConn(ctx, nc) }()
		return done
	}
	done := serve()
	c := <-ready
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
			if s := h.pick(0, b); len(b) != n || s == nil || s.packets == nil {
				t.Fatal("не согласован DATAGRAM или изменён размер", len(b))
			}
		case err := <-finished:
			t.Fatal(err)
		case <-ctx.Done():
			t.Fatal("не доставлен пакет", n)
		}
	}
	if rights&provider.Link != 0 {
		for len(c.Snapshot(d.Name()).Paths) == 0 {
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
