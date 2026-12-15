//go:build !windows

package hub

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/splify2/xsteer/client"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/csum"
	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/route"
	"github.com/splify2/xsteer/transport"
	"github.com/splify2/xsteer/tun"
	"github.com/splify2/xsteer/wire"
	"github.com/splify2/xsteer/xlink"
)

func network(t *testing.T) (identity, identity, identity, ed25519.PrivateKey) {
	t.Helper()
	root, sk, _ := ed25519.GenerateKey(rand.Reader)
	makeID := func(role byte) identity {
		key, e := ecdh.X25519().GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		pub := [32]byte(key.PublicKey().Bytes())
		cert, e := (provider.Cert{Role: role, Key: pub, Rights: 3, Start: uint64(time.Now().Unix()) - 2, End: uint64(time.Now().Unix()) + 3600}).Sign(sk)
		if e != nil {
			t.Fatal(e)
		}
		return identity{[32]byte(key.Bytes()), pub, provider.Trust{Root: [32]byte(root), Chain: cert}}
	}
	return makeID(provider.Hub), makeID(provider.Hub), makeID(provider.Device), sk
}
func meshHub(a, d identity, dir string) *Hub {
	peers := []conf.Peer{{Pub: d.pub, Allowed: []conf.Allowed{{Net: 0x0a4d0001, Mask: 0xffffffff, Plen: 32}}}}
	return &Hub{opt: Options{Conf: &conf.Conf{Provider: true, TLSMode: "legacy", ServiceDir: dir, SNI: "localhost", Trust: a.trust, Peers: peers}, Sec: &conf.Secrets{Priv: a.priv, HasPriv: true}}, router: route.NewRouter(peers)}
}
func TestInteropRelay(t *testing.T) {
	bin := os.Getenv("XSTEER_C")
	if bin == "" {
		t.Skip("запускается tests/xsinterop.sh из steer")
	}
	for _, exitC := range []bool{false, true} {
		t.Run(map[bool]string{true: "Go-вход_C-выход", false: "C-вход_Go-выход"}[exitC], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
			defer cancel()
			a, b, d, sk := network(t)
			dir := t.TempDir()
			listener, e := net.Listen("tcp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer listener.Close()
			hostC, hostGo := b, a
			if exitC {
				hostC, hostGo = a, b
			}
			cfg := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.77.0.2/24\nListenPort = 12345\nServiceDir = %s\nSNI = localhost\nProviderRoot = %s\nCertificate = %x\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.77.0.1/32\n", conf.KeyEncode(hostC.priv), dir, conf.KeyEncode(hostC.trust.Root), hostC.trust.Chain, conf.KeyEncode(d.pub))
			if e = os.WriteFile(dir+"/hub", []byte(cfg), 0600); e != nil {
				t.Fatal(e)
			}
			cmd := exec.CommandContext(ctx, bin, "hub", "tcp", "0", dir+"/hub", "relay", "-")
			cmd.Stderr = os.Stderr
			out, _ := cmd.StdoutPipe()
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			var port uint16
			if _, e = fmt.Fscan(bufio.NewReader(out), &port); e != nil {
				t.Fatal(e)
			}
			entry := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
			exit := listener.Addr().(*net.TCPAddr).AddrPort()
			if exitC {
				entry, exit = exit, entry
			}
			list := xlink.Directory{Start: uint64(time.Now().Unix()) - 1, End: uint64(time.Now().Unix()) + 300, Nodes: []xlink.Node{{Key: a.pub, Addr: exit, Modes: 1}, {Key: b.pub, Addr: entry, Modes: 1, Load: 12, Rate: 63000, RTT: 14000}}}
			raw, e := list.Sign(sk)
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(dir+"/nodes.xsn", raw, 0600); e != nil {
				t.Fatal(e)
			}
			h := meshHub(hostGo, d, dir)
			dev := &captureIP{}
			if !exitC {
				h.dev = []tun.Device{dev}
			}
			done := make(chan error, 1)
			go func() {
				nc, e := listener.Accept()
				if e == nil {
					h.streamConn(ctx, nc)
				}
				done <- e
			}()
			dial := xlink.Dialer{Priv: d.priv, Exit: a.pub, Trust: d.trust, SNI: "localhost"}
			nc, e := dial.Dial(ctx, xlink.Path{Key: b.pub, Addr: entry, Transport: 1})
			if e != nil {
				t.Fatal("нет входа", e)
			}
			defer nc.Close()
			s, e := noise.Connect(nc, d.priv, a.pub, "localhost", d.trust, noise.Channel{Mask: provider.Tun})
			if e != nil {
				t.Fatal("нет выхода", e)
			}
			defer s.Close()
			nc.SetDeadline(time.Now().Add(4 * time.Second))
			if s.Channel.Peer.Key != a.pub {
				t.Fatal("потеряли закрепление выхода")
			}
			other := interopPacket()
			other[11], other[15] = 0x33, 3
			var row [128]byte
			n := wire.BatchBuild(row[:], [][]byte{interopPacket(), other})
			if e = s.Write(1, 0, row[:n]); e != nil {
				t.Fatal(e)
			}
			wire.ProbeBuild(row[:], len(row))
			if e = s.Write(1, 0, row[:]); e != nil {
				t.Fatal(e)
			}
			_, p, e := s.Read()
			if e != nil || wire.PackSize(p) != 128 {
				t.Fatal("нет обратного пакета", p, e)
			}
			nc.Close()
			if e = cmd.Wait(); e != nil {
				t.Fatal(e)
			}
			if e = <-done; e != nil {
				t.Fatal(e)
			}
			if !exitC && (len(dev.packets) != 1 || !bytes.Equal(dev.packets[0], interopPacket()) || h.stats.dropped.Load() != 1) {
				t.Fatal("фильтр выхода", dev.packets)
			}
		})
	}
}

// Эмулируем ровный источник у TUN и потери полисера в показаниях
// транспортного счётчика. Сокеты, IK, отчёты, пробы и смена пути настоящие.
type pacedDevice struct {
	devicePair
	next  time.Time
	ready bool
}

func (d *pacedDevice) WaitRead(time.Duration) (bool, error) {
	if d.next.IsZero() {
		d.next = time.Now()
	}
	time.Sleep(time.Until(d.next))
	d.next = d.next.Add(10 * time.Millisecond)
	d.ready = true
	return true, nil
}
func (d *pacedDevice) Read(p []byte) (int, error) {
	if !d.ready {
		return 0, tun.ErrAgain
	}
	d.ready = false
	clear(p[:1250])
	copy(p, interopPacket())
	binary.BigEndian.PutUint16(p[2:4], 1250)
	clear(p[10:12])
	binary.BigEndian.PutUint16(p[10:12], csum.Of(p[:20]))
	binary.BigEndian.PutUint16(p[24:26], 1250-20)
	return 1250, nil
}

// Считаем на выходе пакеты того же внутреннего UDP-потока до и после
// смены транспорта. Измерения xlink в этот счётчик попасть не могут.
type flowSink struct {
	devicePair
	packets atomic.Uint64
}

func (s *flowSink) Write(p []byte) (int, error) {
	if len(p) == 1250 && csum.Of(p[:20]) == 0 && bytes.Equal(p[12:24], interopPacket()[12:24]) {
		s.packets.Add(1)
	}
	return len(p), nil
}

type policer struct {
	net.Conn
	samples atomic.Uint64
}

func (p *policer) PathStats() (uint32, uint64, uint64) {
	n := p.samples.Add(1)
	return 30000, 200 * n, 10 * n
}
func TestSwitchOnSustainedLoss(t *testing.T) {
	for _, name := range []string{"смена_транспорта", "через_вход", "другой_порт_из_двух_соединений"} {
		t.Run(name, func(t *testing.T) {
			via, port := name == "через_вход", name == "другой_порт_из_двух_соединений"
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 85*time.Second)
			defer cancel()
			a, b, d, sk := network(t)
			dir := t.TempDir()
			h := meshHub(a, d, dir)
			h.opt.Conf.LinkKbps = 90000
			sink := &flowSink{}
			h.dev = []tun.Device{sink}
			q, e := transport.Listen("127.0.0.1:0", 0)
			if e != nil {
				t.Fatal(e)
			}
			defer q.Close()
			addr := q.Addr().(*net.UDPAddr).AddrPort()
			host := h
			tcp := addr.String()
			if via {
				host = meshHub(b, d, dir)
			}
			if port || via {
				tcp = "127.0.0.1:0"
			}
			l, e := net.Listen("tcp4", tcp)
			if e != nil {
				t.Fatal(e)
			}
			defer l.Close()
			if port || via {
				entryKey := b.pub
				if port {
					entryKey = a.pub
				}
				entry := l.Addr().(*net.TCPAddr).AddrPort()
				list := xlink.Directory{Start: uint64(time.Now().Unix()) - 1, End: uint64(time.Now().Unix()) + 300, Nodes: []xlink.Node{{Key: a.pub, Addr: addr, Modes: 2}, {Key: entryKey, Addr: entry, Modes: 1, Load: 12, Rate: 63000, RTT: 14000}}}
				raw, e := list.Sign(sk)
				if e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(dir+"/nodes.xsn", raw, 0600); e != nil {
					t.Fatal(e)
				}
			}
			var wg sync.WaitGroup
			defer func() { cancel(); l.Close(); q.Close(); wg.Wait() }()
			wg.Go(func() {
				for {
					accept, e := q.Accept(ctx)
					if e != nil {
						return
					}
					nc, e := accept(ctx)
					if e != nil {
						return
					}
					wg.Go(func() { h.streamConn(ctx, &policer{Conn: nc}) })
				}
			})
			wg.Go(func() {
				for {
					nc, e := l.Accept()
					if e != nil {
						return
					}
					wg.Go(func() { host.streamConn(ctx, nc) })
				}
			})
			dev := &pacedDevice{}
			cf := &conf.Conf{LinkKbps: 90000, Provider: true, TLSMode: "legacy", Trust: d.trust, Transport: "auto", SNI: "localhost", Peers: []conf.Peer{{Pub: a.pub, Endpoint: "127.0.0.1", EndpointPort: int(addr.Port())}}}
			opt := client.Options{Managed: true, NoNetWatch: true, Conns: 1, Devs: []tun.Device{dev}, Conf: cf, Sec: &conf.Secrets{Priv: d.priv, HasPriv: true}}
			if port {
				opt.Conns = 2
				opt.Devs = append(opt.Devs, &devicePair{})
			}
			done := make(chan error, 1)
			wg.Go(func() { done <- client.Run(ctx, opt) })
			ticker := time.NewTicker(100 * time.Millisecond)
			defer ticker.Stop()
			var before, after uint64
			want := uint32(1)
			if via {
				want = 2
			}
			for {
				select {
				case <-ticker.C:
					snap := h.paths.book.Snapshot()
					r := snap[xlink.ID{Key: d.pub}]
					if r.Action == 0 && r.Transport == 2 {
						before = sink.packets.Load()
					}
					if port {
						other := snap[xlink.ID{Key: d.pub, Conn: 1}]
						if r.Port != uint32(l.Addr().(*net.TCPAddr).Port) || other.Transport != 2 || other.Action != 0 || h.peerSess[0][1].Load() == nil {
							continue
						}
					}
					if r.Action == want && r.Transport == 1 && r.Result > 0 {
						if r.Switch == nil || r.Switch.Reason != xlink.Loss || r.Switch.From.Loss != 50 || r.Switch.From.Rate < 900 || r.Switch.To.RTT == 0 {
							t.Fatal("нет подтверждённой причины", r.Switch)
						}
						if before == 0 {
							t.Fatal("нет доставки до смены входа")
						}
						if after == 0 {
							after = sink.packets.Load()
						}
						if sink.packets.Load() < after+5 {
							continue
						}
						data, e := h.statusJSON()
						if e != nil || !bytes.Contains(data, []byte("проба")) {
							t.Fatal("нет результата в статусе хаба", string(data), e)
						}
						t.Log(r.Switch)
						return
					}
				case e := <-done:
					t.Fatalf("клиент остановился %v, статус %+v", e, h.PathStatus())
				case <-ctx.Done():
					t.Fatalf("нет перехода %+v", h.PathStatus())
				}
			}
		})
	}
}

// Клиент C получает каталог от Go и выбирает другой вход, подтвердив
// сквозной обмен с тем же выходом до закрытия первого соединения.
func TestInteropSwitch(t *testing.T) {
	bin := os.Getenv("XSTEER_C")
	if bin == "" {
		t.Skip("запускается tests/xsinterop.sh из steer")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	a, b, d, sk := network(t)
	dir := t.TempDir()
	exit, entry := meshHub(a, d, dir), meshHub(b, d, dir)
	exit.paths.links.Update(time.Now(), xlink.ID{Key: b.pub}, 51000, xlink.Report{Rate: 51000, RTT: 23000})
	q, e := transport.Listen("127.0.0.1:0", 0)
	if e != nil {
		t.Fatal(e)
	}
	defer q.Close()
	addr := q.Addr().(*net.UDPAddr).AddrPort()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	list := xlink.Directory{Start: uint64(time.Now().Unix()) - 1, End: uint64(time.Now().Unix()) + 300, Nodes: []xlink.Node{{Key: a.pub, Addr: addr, Modes: 2}, {Key: b.pub, Addr: l.Addr().(*net.TCPAddr).AddrPort(), Modes: 1, Load: 12, Rate: 63000, RTT: 14000}}}
	raw, e := list.Sign(sk)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(dir+"/nodes.xsn", raw, 0600); e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	defer func() { cancel(); l.Close(); q.Close(); wg.Wait() }()
	wg.Go(func() {
		for {
			accept, e := q.Accept(ctx)
			if e != nil {
				return
			}
			nc, e := accept(ctx)
			if e != nil {
				return
			}
			wg.Go(func() { exit.streamConn(ctx, nc) })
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
	cfg := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.77.0.1/24\nSNI = localhost\nProviderRoot = %s\nCertificate = %x\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.77.0.0/24\nEndpoint = %s\n", conf.KeyEncode(d.priv), conf.KeyEncode(d.trust.Root), d.trust.Chain, conf.KeyEncode(a.pub), addr)
	if e = os.WriteFile(dir+"/client", []byte(cfg), 0600); e != nil {
		t.Fatal(e)
	}
	cmd := exec.CommandContext(ctx, bin, "client", "quic", fmt.Sprint(addr.Port()), dir+"/client", "switch", "-")
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("нет перехода %v %s", e, out)
	}
}

// Go передаёт оценку предыдущего раунда. Хаб C связывает её с ключом
// собеседника и отклоняет даже сертификат хаба без записи в каталоге.
func TestInteropMesh(t *testing.T) {
	bin := os.Getenv("XSTEER_C")
	if bin == "" {
		t.Skip("запускается tests/xsinterop.sh из steer")
	}
	for _, listed := range []bool{true, false} {
		t.Run(map[bool]string{true: "замер", false: "хаб_вне_каталога"}[listed], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			a, b, d, sk := network(t)
			dir := t.TempDir()
			cfg := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.77.0.2/24\nListenPort = 12345\nServiceDir = %s\nSNI = localhost\nProviderRoot = %s\nCertificate = %x\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.77.0.1/32\n", conf.KeyEncode(a.priv), dir, conf.KeyEncode(a.trust.Root), a.trust.Chain, conf.KeyEncode(d.pub))
			if e := os.WriteFile(dir+"/hub", []byte(cfg), 0600); e != nil {
				t.Fatal(e)
			}
			cmd := exec.CommandContext(ctx, bin, "hub", "tcp", "0", dir+"/hub", "mesh", "-")
			pipe, e := cmd.StdoutPipe()
			if e != nil {
				t.Fatal(e)
			}
			out := bufio.NewReader(pipe)
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			var port uint16
			if _, e = fmt.Fscan(out, &port); e != nil {
				t.Fatal(e)
			}
			addr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
			now := uint64(time.Now().Unix())
			list := xlink.Directory{Start: now - 1, End: now + 60, Nodes: []xlink.Node{{Key: a.pub, Addr: addr, Modes: 1}}}
			if listed {
				list.Nodes = append(list.Nodes, xlink.Node{Key: b.pub, Addr: netip.MustParseAddrPort("192.0.2.2:443"), Modes: 1})
			}
			raw, e := list.Sign(sk)
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(dir+"/nodes.xsn", raw, 0600); e != nil {
				t.Fatal(e)
			}
			dial := xlink.Dialer{Priv: b.priv, Exit: a.pub, Trust: b.trust, SNI: "localhost"}
			q, _, probeErr := dial.Probe(ctx, xlink.Path{Key: a.pub, Addr: addr, Transport: 1}, true, xlink.Report{Rate: 75000, RTT: 17000})
			var got map[string]struct {
				Rate uint32 `json:"rate_kbps"`
				RTT  uint32 `json:"rtt_us"`
			}
			decodeErr := json.NewDecoder(out).Decode(&got)
			e = cmd.Wait()
			if !listed {
				if e == nil || probeErr == nil || ctx.Err() != nil {
					t.Fatal("не отвергнут посторонний хаб", e, probeErr)
				}
				return
			}
			r := got["хаб/"+conf.KeyEncode(b.pub)+"/1"]
			if e != nil || decodeErr != nil || probeErr != nil || q.Rate == 0 || r.Rate != 75000 || r.RTT != 17000 {
				t.Fatal(e, decodeErr, probeErr, q, got)
			}
		})
	}
}

func TestPathBudget(t *testing.T) {
	var p pathState
	a, b := [32]byte{1}, [32]byte{2}
	for i := 0; i < 12; i++ {
		if !p.admit(a) {
			t.Fatal(i)
		}
	}
	if p.admit(a) || !p.admit(b) {
		t.Fatal("квота ключа")
	}
	p.budget[a] = bucket{at: time.Now().Add(-time.Minute), n: 12}
	if !p.admit(a) {
		t.Fatal("квота не восстановилась")
	}
}
