//go:build xtunbench

package hub

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/splify2/xsteer/client"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/internal/qos"
	"github.com/splify2/xsteer/route"
	"github.com/splify2/xsteer/tests/xtun/latency"
	"github.com/splify2/xsteer/transport"
	"github.com/splify2/xsteer/tun"
)

// Стенд без CAP_NET_ADMIN. Задержка стоит между внутренним TCP и
// чтением TUN. Транспорт самого туннеля работает через loopback.
type benchTun struct {
	echo   *benchEcho
	l      *channel.Endpoint
	q      chan scheduled
	ready  chan []byte
	first  []byte
	link   *benchLink
	repeat atomic.Uint64
	sender bool
}
type scheduled struct {
	b  []byte
	at time.Time
}

func (d *benchTun) WaitRead(t time.Duration) (bool, error) {
	if d.first == nil {
		select {
		case d.first = <-d.ready:
		case <-time.After(t):
		}
	}
	return d.first != nil, nil
}
func (d *benchTun) Read(b []byte) (int, error) {
	p := d.first
	d.first = nil
	if p == nil {
		select {
		case p = <-d.ready:
		default:
			return 0, tun.ErrAgain
		}
	}
	return copy(b, p), nil
}
func (d *benchTun) Write(b []byte) (int, error) {
	if d.echo != nil && len(b) >= 120 && (b[9] == 17 || b[9] == 1) {
		d.reflect(b)
		return len(b), nil
	}
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(bytes.Clone(b))})
	d.l.InjectInbound(ipv4.ProtocolNumber, p)
	p.DecRef()
	return len(b), nil
}
func (d *benchTun) schedule(ctx context.Context) {
	defer close(d.q)
	var next time.Time
	high := make(map[uint32]uint32)
	for {
		p := d.l.ReadContext(ctx)
		if p == nil {
			return
		}
		v := p.ToView()
		b := bytes.Clone(v.AsSlice())
		v.Release()
		p.DecRef()
		// Считаем повторы каждого потока до потерь
		// в TUN, включая повторы с изменившимися границами сегментов.
		if d.sender && len(b) >= 40 && b[9] == 6 {
			if payload := len(b) - 20 - int(b[32]>>4)*4; payload > 0 {
				seq := binary.BigEndian.Uint32(b[24:])
				ports := binary.BigEndian.Uint32(b[20:])
				last, seen := high[ports]
				if seen && int32(seq-last) < 0 {
					d.repeat.Add(1)
				}
				if end := seq + uint32(payload); !seen || int32(end-last) > 0 {
					high[ports] = end
				}
			}
		}
		if d.link != nil {
			var ok bool
			next, ok = d.link.schedule(time.Now(), len(b))
			if !ok {
				continue
			}
		}
		select {
		case d.q <- scheduled{b, next}:
		case <-ctx.Done():
			return
		}
	}
}
func (d *benchTun) deliver(ctx context.Context) {
	for v := range d.q {
		if delay := time.Until(v.at); delay > 0 {
			time.Sleep(delay)
		}
		select {
		case d.ready <- v.b:
		case <-ctx.Done():
			return
		}
	}
}
func (*benchTun) Name() string     { return "bench" }
func (*benchTun) Flush() error     { return nil }
func (*benchTun) Close() error     { return nil }
func (*benchTun) SetMTU(int) error { return nil }

// TestNative запускается в двух процессах из tests/xtun/native.sh.
func TestNative(t *testing.T) {
	ctx := t.Context()
	mode, dir := os.Getenv("XS_MODE"), os.Getenv("XS_WORK")
	if dir == "" {
		t.Skip("запускайте через tests/xtun/native.sh")
	}
	hub := os.Getenv("XS_ROLE") == "hub"
	slot := byte(2)
	role := conf.RoleSpoke
	profile := mode
	if hub {
		role = conf.RoleHub
		slot = 1
		profile = "hub"
	}
	cfg, sec, e := conf.Load(filepath.Join(dir, profile+".conf"), role)
	if e != nil {
		t.Fatal(e)
	}
	upload := os.Getenv("XS_UPLOAD") == "1"
	sender := hub != upload
	var link *benchLink
	if os.Getenv("XS_OUTER") != "1" {
		link = newBenchLink(t, !sender)
	}
	size := benchInt(t, "XS_BYTES", 200000000)
	flows := benchInt(t, "XS_FLOWS", 1)
	if flows < 1 || flows > 16 || size%flows != 0 {
		t.Fatal("XS_FLOWS должен быть 1…16 и делить XS_BYTES")
	}
	if size == 0 {
		t.Fatal("XS_BYTES должен быть положительным")
	}
	s, d := newBenchStack(t, ctx, [4]byte{10, 79, 0, slot}, 1439, 4<<20, sender, link)
	if os.Getenv("XS_LATENCY") == "1" {
		if link != nil {
			t.Fatal("для XS_LATENCY нужен XS_OUTER=1")
		}
		d.echo = &benchEcho{hub: hub}
	}
	addr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 79, 0, 1}), Port: 5201}
	portFile := filepath.Join(dir, "port")
	var dev tun.Device = d
	var gro *tun.BenchGRO
	if sender {
		if os.Getenv("XS_BULK") == "1" {
			cfg.Traffic = []qos.Rule{{Protocol: 6, Port: 5201, Class: qos.Bulk}}
		}
		if every := benchInt(t, "XS_GRO_EVERY", 0); every > 0 {
			gro = tun.NewBenchGRO(d, every)
			dev = gro
		}
		defer func() {
			var pairs, lost, police uint64
			if gro != nil {
				pairs, lost = gro.Stats()
			}
			if d.link != nil {
				police = d.link.dropped.Load()
			}
			fmt.Printf("GRO pairs %d drops %d policer %d TCP repeats %d\n", pairs, lost, police, d.repeat.Load())
		}()
	}
	if hub {
		h := &Hub{opt: Options{Sec: sec, Conf: cfg}, router: route.NewRouter(cfg.Peers), dev: shareDevs([]tun.Device{dev})}
		w := &worker{h: h, dev: dev}
		go w.tunLoop(ctx)
		var port int
		if mode == "tcp" {
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			port = l.Addr().(*net.TCPAddr).Port
			go h.streamServe(ctx, l)
		} else {
			l, err := transport.Listen("127.0.0.1:0", 0)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			port = l.Addr().(*net.UDPAddr).Port
			go func() {
				for {
					accept, e := l.Accept(ctx)
					if e != nil {
						return
					}
					nc, e := accept(ctx)
					if e != nil {
						return
					}
					go h.streamConn(ctx, nc)
				}
			}()
		}
		ln, err := gonet.ListenTCP(s, addr, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		if err := os.WriteFile(portFile, []byte(strconv.Itoa(port)), 0600); err != nil {
			t.Fatal(err)
		}
		conns := make([]net.Conn, flows)
		for i := range conns {
			conn, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conns[i] = conn
		}
		conn := conns[0]
		if upload {
			elapsed := benchTransfer(t, conns, size, false)
			if err := binary.Write(conn, binary.BigEndian, elapsed); err != nil {
				t.Fatal(err)
			}
		} else {
			benchTransfer(t, conns, size, true)
		}
		// Запись в стек может завершиться задолго до получения хвоста
		// на другом конце. Под -race и с потерями ждём подтверждения
		// клиента, пока UDP-релей продолжает обслуживать оба направления.
		conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "complete"), nil, 0600); err != nil {
			t.Fatal(err)
		}
		stats := h.flows.Snapshot(time.Now(), &h.qstats)
		fmt.Printf("Hub dropped %d classes %+v\n", h.stats.dropped.Load(), stats)
		if d.echo != nil && os.Getenv("XS_ASSERT_FAST") == "1" && stats.Fast < 2 {
			t.Fatal("хаб не видит игру и ICMP")
		}
		return
	}
	port, e := os.ReadFile(portFile)
	if e != nil {
		t.Fatal(e)
	}
	cfg.Peers[0].Endpoint = "127.0.0.1"
	cfg.Peers[0].EndpointPort, e = strconv.Atoi(string(port))
	if e != nil {
		t.Fatal(e)
	}
	cc, _ := strconv.Atoi(os.Getenv("XS_CONNS"))
	rate := benchInt(t, "XS_RATE", 0)
	if upload {
		cfg.BrutalBPS = uint64(rate) * 125
	} else {
		cfg.ReceiveKbps = uint32(rate)
	}
	ready := make(chan *client.Client, 1)
	done := make(chan error, 1)
	go func() {
		done <- client.Run(ctx, client.Options{AESPreferred: true, Managed: true, NoNetWatch: true, Devs: []tun.Device{dev}, Conf: cfg, Sec: sec, Conns: cc, Ready: func(c *client.Client) { ready <- c }})
	}()
	var user *client.Client
	select {
	case user = <-ready:
	case e := <-done:
		t.Fatal(e)
	}
	time.Sleep(time.Second)
	stop := make(chan struct{})
	if d.echo != nil {
		go latency.Run(stop, d.probe)
		time.Sleep(3 * time.Second)
		state := user.Snapshot("")
		fmt.Printf("IDLE classes %+v\n", state.Classes)
		if os.Getenv("XS_ASSERT_FAST") == "1" && (state.Classes.Fast != 2 || state.Conns != cc) {
			close(stop)
			t.Fatalf("до открытия TCP ожидаются ICMP и игра в Fast на %d путях", cc)
		}
	}
	start := time.Now()
	conns := make([]net.Conn, flows)
	for i := range conns {
		conn, err := gonet.DialContextTCP(ctx, s, addr, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conns[i] = conn
	}
	c := conns[0]
	var elapsed time.Duration
	if upload {
		benchTransfer(t, conns, size, true)
		// Замер всегда делает получатель. Хаб возвращает длительность
		// по внутреннему TCP, пока обе стороны туннеля ещё работают.
		if err := binary.Read(c, binary.BigEndian, &elapsed); err != nil {
			t.Fatal(err)
		}
	} else {
		elapsed = benchTransfer(t, conns, size, false)
	}
	if d.echo != nil {
		close(stop)
		end := time.Now()
		time.Sleep(500 * time.Millisecond)
		d.report(start, end)
	}
	speed := float64(size) * 8 / elapsed.Seconds() / 1e6
	js, _ := json.Marshal(user.Snapshot(""))
	fmt.Printf("RESULT %.2f Mbps %d bytes %s\n", speed, size, js)
	if _, err := c.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	// Дождаться приёма последнего байта и возможного повтора TCP.
	for deadline := time.Now().Add(30 * time.Second); ; {
		_, err := os.Stat(filepath.Join(dir, "complete"))
		if err == nil {
			break
		}
		if !os.IsNotExist(err) || time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Один интервал на все потоки, до последнего байта у получателя.
func benchTransfer(t *testing.T, conns []net.Conn, size int, send bool) time.Duration {
	begin := time.Now()
	var wg sync.WaitGroup
	for _, conn := range conns {
		wg.Go(func() {
			buf := make([]byte, 128<<10)
			transfer := conn.Read
			if send {
				transfer = conn.Write
			}
			for remain := size / len(conns); remain > 0; {
				n, err := transfer(buf[:min(remain, len(buf))])
				if err != nil {
					t.Error(err)
					return
				}
				remain -= n
			}
		})
	}
	wg.Wait()
	return time.Since(begin)
}

func newBenchStack(t *testing.T, ctx context.Context, ip [4]byte, mtu uint32, maxRead int, sender bool, link *benchLink) (*stack.Stack, *benchTun) {
	t.Helper()
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}})
	t.Cleanup(s.Close)
	d := &benchTun{sender: sender, l: channel.New(16384, mtu, ""), q: make(chan scheduled, 16384), ready: make(chan []byte, 16384)}
	d.link = link
	go d.schedule(ctx)
	go d.deliver(ctx)
	chk := func(err tcpip.Error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	// Увеличенное окно позволяет воспроизвести всплеск на TUN после
	// поступления сгруппированных подтверждений.
	window := benchInt(t, "XS_TCP_BUFFER_KB", 2048) * 1024
	chk(s.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpip.TCPSendBufferSizeRangeOption{Min: 4096, Default: window, Max: max(window, 4<<20)}))
	chk(s.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpip.TCPReceiveBufferSizeRangeOption{Min: 4096, Default: window, Max: max(window, maxRead)}))
	chk(s.CreateNIC(1, d.l))
	a := tcpip.AddrFrom4(ip)
	chk(s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: a.WithPrefix()}, stack.AddressProperties{}))
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	return s, d
}
