package node

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/splify2/xsteer/bootstrap"
	"github.com/splify2/xsteer/client"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/noise"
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

// Этот стенд использует реальные часы и отдельную сессию IK на каждый
// поток xtun. Для проверки границ без ожидания есть TestScalePlateau.
func TestParallelSessions(t *testing.T) {
	if os.Getenv("XSTEER_TEST_PLATEAU") != "1" {
		t.Skip("длинная проверка, XSTEER_TEST_PLATEAU=1")
	}
	n, err := Open(config(t), "", "")
	if err != nil {
		t.Fatal(err)
	}
	start(t, n)
	g := grant()
	g.Rights = 1
	link, err := n.issue(g, "", "")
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
	defer k.Wipe()
	c.Transport = "tcp"
	ctx, cancel := context.WithTimeout(t.Context(), 70*time.Second)
	defer cancel()
	var send func([]byte)
	if bin := os.Getenv("STEER_XNODE_PLATEAU"); bin != "" {
		dir := t.TempDir()
		text, e := conf.Render(c, k)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(dir+"/profile", []byte(text), 0600); e != nil {
			t.Fatal(e)
		}
		input, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			t.Fatal(e)
		}
		defer input.Close()
		f, e := input.File()
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		output, e := net.DialUDP("udp4", nil, input.LocalAddr().(*net.UDPAddr))
		if e != nil {
			t.Fatal(e)
		}
		defer output.Close()
		cmd := exec.CommandContext(ctx, bin, "xsteer", "--device", "xsmem0", "--config", "profile")
		cmd.Dir = dir
		cmd.ExtraFiles = []*os.File{f}
		cmd.Stderr = os.Stderr
		if e = cmd.Start(); e != nil {
			t.Fatal(e)
		}
		defer func() { cancel(); cmd.Wait() }()
		send = func(p []byte) {
			if _, e := output.Write(p); e != nil {
				t.Fatal(e)
			}
		}
	} else {
		d := &testDevice{make(chan []byte, 16), make(chan []byte, 1)}
		done := make(chan error, 1)
		go func() {
			done <- client.Run(ctx, client.Options{Managed: true, NoNetWatch: true, Devs: []tun.Device{d}, Conf: c, Sec: k, Logf: t.Logf})
		}()
		defer func() { cancel(); <-done }()
		send = func(p []byte) {
			select {
			case d.input <- p:
			default:
			}
		}
	}
	count := func() int { n.mu.Lock(); defer n.mu.Unlock(); return n.stats[n.id].Connections }
	wait(t, func() bool { return count() == 1 })
	started := time.Now()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for i := 0; count() != 4; i++ {
		select {
		case <-ctx.Done():
			t.Fatal("нет расширения", count())
		case <-tick.C:
			p := make([]byte, 1000)
			copy(p, []byte{0x45, 0, 3, 232, 0, 0, 0, 0, 64, 17, 0x62, 0x67, 10, 77, 0, 2, 10, 77, 0, 3, 4, byte(i), 4, 1, 3, 212})
			send(p)
		}
		if time.Since(started) < 30*time.Second && count() > 1 {
			t.Fatal("слишком рано")
		}
	}
	t.Log("четыре сеанса через", time.Since(started))
	stopped := time.Now()
	for count() != 1 {
		if time.Since(stopped) > 15*time.Second {
			t.Fatal("лишние сеансы", count())
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Log("один сеанс через", time.Since(stopped))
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

func TestUpdateWithFourStreams(t *testing.T) {
	n, err := Open(config(t), "", "")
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
	cfg, sec, err := conf.Parse(raw, conf.RoleSpoke)
	if err != nil {
		t.Fatal(err)
	}
	defer sec.Wipe()
	cfg.Transport = "quic"
	ctx, stop := context.WithTimeout(t.Context(), 12*time.Second)
	defer stop()
	var attempts atomic.Int32
	ready := make(chan *client.Client, 1)
	done := make(chan error, 1)
	d := &testDevice{make(chan []byte, 1), make(chan []byte, 1)}
	go func() {
		done <- client.Run(ctx, client.Options{
			Managed: true, NoNetWatch: true, Conns: 4, Devs: []tun.Device{d}, Conf: cfg, Sec: sec,
			Logf: t.Logf,
			DialControl: func(string, string, syscall.RawConn) error {
				attempts.Add(1)
				return nil
			}, Ready: func(c *client.Client) { ready <- c },
		})
	}()
	var c *client.Client
	select {
	case c = <-ready:
	case e := <-done:
		t.Fatal(e)
	}
	defer func() { stop(); <-done }()
	// Ждём первый отчёт со всех путей. К этому моменту стартовая
	// синхронизация профиля успевает освободить служебное соединение.
	for len(c.Snapshot("").Paths) != 4 {
		select {
		case <-ctx.Done():
			t.Fatal("не подняты четыре пути", c.Snapshot("").Conns)
		case <-time.After(10 * time.Millisecond):
		}
	}
	nc, err := dialHub(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	nc.SetDeadline(time.Now().Add(4 * time.Second))
	s, err := noise.Connect(nc, sec.Priv, cfg.Peers[0].Pub, cfg.SNI, cfg.Trust, noise.Channel{Mode: 1, Mask: provider.Link})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.Write(xlink.UpdateOp, 0, nil); err != nil {
		t.Fatal(err)
	}
	if _, err = readParts(s, xlink.UpdateMax); err != nil {
		t.Fatal(err)
	}
	// Четыре пути данных и один стартовый запрос обновления.
	if got := attempts.Load(); got != 5 {
		t.Fatal("повторные подключения", got)
	}
	if cnt := c.Snapshot("").Conns; cnt != 4 {
		t.Fatal("обновление закрыло путь", cnt)
	}
}
