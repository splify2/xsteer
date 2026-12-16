package node

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/splify2/xsteer/bootstrap"
	"github.com/splify2/xsteer/client"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/tun"
	"github.com/splify2/xsteer/xlink"
)

// Память заменяет только устройство ОС. Хаб и оба транспорта работают на петле.
type testDevice struct{ input, output chan []byte }

func (d *testDevice) Read(p []byte) (int, error) {
	select {
	case b := <-d.input:
		return copy(p, b), nil
	default:
		return 0, tun.ErrAgain
	}
}
func (d *testDevice) WaitRead(t time.Duration) (bool, error) {
	if len(d.input) == 0 {
		time.Sleep(min(t, 5*time.Millisecond))
	}
	return len(d.input) > 0, nil
}
func (d *testDevice) Write(p []byte) (int, error) {
	select {
	case d.output <- bytes.Clone(p):
	default:
	}
	return len(p), nil
}
func (*testDevice) Name() string     { return "xsmem0" }
func (*testDevice) Close() error     { return nil }
func (*testDevice) Flush() error     { return nil }
func (*testDevice) SetMTU(int) error { return nil }

func checkPackets(t *testing.T, n *Node, profile []byte, file string) {
	t.Helper()
	bin := os.Getenv("STEER_XNODE_PACKET")
	if bin == "" {
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	c, k, e := conf.Parse(profile, conf.RoleSpoke)
	if e != nil {
		t.Fatal(e)
	}
	defer k.Wipe()
	c.Transport = "quic"
	d := &testDevice{make(chan []byte, 1), make(chan []byte, 1)}
	done := make(chan error, 1)
	go func() {
		done <- client.Run(ctx, client.Options{Managed: true, NoNetWatch: true, Conns: 1, Devs: []tun.Device{d}, Conf: c, Sec: k, Logf: func(string, ...any) {}})
	}()
	defer func() { cancel(); <-done }()
	wait(t, func() bool { n.mu.Lock(); defer n.mu.Unlock(); return n.active > 0 })
	cmd := exec.CommandContext(ctx, bin, file)
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	result := make(chan error, 1)
	go func() { result <- cmd.Wait() }()
	select {
	case e := <-result:
		t.Fatal("клиент steer завершился до обмена", e)
	case <-ctx.Done():
		t.Fatal("нет пакета от steer")
	case p := <-d.output:
		want := []byte{0x45, 0, 0, 28, 0, 0, 0, 0, 63, 17, 0x67, 0x33, 10, 77, 0, 3, 10, 77, 0, 2, 4, 0, 4, 1, 0, 8, 0, 0}
		if !bytes.Equal(p, want) {
			t.Fatal("пакет от steer изменился")
		}
		p[8], p[10], p[15], p[19] = 64, 0x66, 2, 3
		d.input <- p
	}
	if e = <-result; e != nil {
		t.Fatal("ответ xtun не доставлен", e)
	}
}

func TestMeshTwoClients(t *testing.T) {
	a, err := Open(config(t), "", "")
	if err != nil {
		t.Fatal(err)
	}
	start(t, a)
	g := grant()
	g.Role = "join"
	join, err := a.issue(g, "", "")
	if err != nil {
		t.Fatal(err)
	}
	b, err := Open(config(t), join, "")
	if err != nil {
		t.Fatal(err)
	}
	start(t, b)
	wait(t, func() bool { a.mu.Lock(); defer a.mu.Unlock(); return a.stats[b.id].Seen != 0 })
	pair := func(n *Node, transport string) *testDevice {
		g := grant()
		g.Nodes = []string{n.id}
		link, err := a.issue(g, "", "")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := bootstrap.Import(t.Context(), link, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		c, k, err := conf.Parse(raw, conf.RoleSpoke)
		if err != nil {
			t.Fatal(err)
		}
		c.Transport = transport
		d := &testDevice{make(chan []byte, 1), make(chan []byte, 1)}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() {
			done <- client.Run(ctx, client.Options{Managed: true, NoNetWatch: true, Conns: 1, Devs: []tun.Device{d}, Conf: c, Sec: k, Logf: func(string, ...any) {}})
		}()
		t.Cleanup(func() { cancel(); <-done; k.Wipe() })
		wait(t, func() bool { n.mu.Lock(); defer n.mu.Unlock(); return n.active > 0 })
		return d
	}
	first := pair(a, "tcp")
	second := pair(b, "quic")
	wait(t, func() bool { a.mu.Lock(); defer a.mu.Unlock(); return a.routes.remote[1] != nil })
	send := func(src, dst *testDevice, from, to byte) {
		pkt := []byte{0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0x66, 0x33, 10, 77, 0, from, 10, 77, 0, to, 4, 0, 4, 1, 0, 8, 0, 0}
		src.input <- pkt
		select {
		case p := <-dst.output:
			if len(p) != len(pkt) || p[8] != 63 || p[15] != from || p[19] != to {
				t.Fatal(p)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("нет доставки", from, to)
		}
	}
	send(first, second, 2, 3)
	send(second, first, 3, 2)
}

func TestLiveDirectory(t *testing.T) {
	cfg := config(t)
	legacy, _, root := oldVolume(t, cfg)
	cfg.SNI = "new.test"
	n, err := Open(cfg, "", "")
	if err != nil {
		t.Fatal(err)
	}
	start(t, n)
	link, err := n.issue(grant(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := bootstrap.Import(t.Context(), link, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	raw = legacyProfile(t, raw, legacy, cfg.IP)
	path := t.TempDir() + "/client.conf"
	if err = os.WriteFile(path, append(raw, []byte("# локальная пометка\n")...), 0600); err != nil {
		t.Fatal(err)
	}
	c, k, err := conf.Load(path, conf.RoleSpoke)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Wipe()
	if c.SNI != xlink.DefaultSNI(root) || c.TLSName != c.SNI || dial(raw, provider.Link) != nil {
		t.Fatal("профиль XSN4 не перешёл на временное имя")
	}
	checkHello(t, c)
	ctx, cancel := context.WithCancel(t.Context())
	d := &testDevice{make(chan []byte, 1), make(chan []byte, 1)}
	done := make(chan error, 1)
	go func() {
		done <- client.Run(ctx, client.Options{Managed: true, NoNetWatch: true, Conns: 1, Devs: []tun.Device{d}, Conf: c, Sec: k, Logf: t.Logf, SaveDirectory: func(b []byte) error { return conf.UpdateDirectoryFile(path, c, k.Priv, b) }})
	}()
	defer func() { cancel(); <-done }()
	wait(t, func() bool { n.mu.Lock(); defer n.mu.Unlock(); return n.pending(&n.data.Network) == 0 })
	updated, sec, err := conf.Load(path, conf.RoleSpoke)
	if err != nil {
		t.Fatal(err)
	}
	defer sec.Wipe()
	body, _ := os.ReadFile(path)
	if !bytes.Contains(body, []byte("# локальная пометка")) || sec.Priv != k.Priv || updated.SNI != "new.test" || updated.TLSName != updated.SNI {
		t.Fatal("не применён каталог")
	}
	if _, _, err = updated.WithDirectory(c.SignedNodes, updated.Trust); err == nil {
		t.Fatal("откат каталога")
	}
}
