//go:build xtunbench

package hub

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type delayedPacket struct {
	b      [2048]byte
	n      int
	socket *net.UDPConn
	dest   netip.AddrPort
	due    time.Time
}

// TestUDPDelay запускается в отдельном процессе. Все пути делят
// полосу и полисер, но хаб видит отдельный UDP-порт каждого пути.
func TestUDPDelay(t *testing.T) {
	dir := os.Getenv("XS_WORK")
	if dir == "" || os.Getenv("XS_OUTER") != "1" {
		t.Skip("запускайте через tests/xtun/native.sh")
	}
	rawPort, err := os.ReadFile(filepath.Join(dir, "hub.port"))
	if err != nil {
		t.Fatal(err)
	}
	server, err := netip.ParseAddrPort("127.0.0.1:" + string(rawPort))
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(t.Context(), syscall.SIGTERM)
	defer stop()
	var wg sync.WaitGroup
	var sockets []*net.UDPConn
	open := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		sockets = append(sockets, c)
		c.SetReadBuffer(4 << 20)
		c.SetWriteBuffer(4 << 20)
		raw, err := c.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		if err = raw.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 1) }); err != nil {
			t.Fatal(err)
		}
		return c
	}
	front := open()
	context.AfterFunc(ctx, func() { front.Close() })
	fail := func(err error) {
		if ctx.Err() == nil {
			t.Error(err)
			stop()
		}
	}
	pool := sync.Pool{New: func() any { return new(delayedPacket) }}
	type lane struct {
		sync.Mutex
		link *benchLink
		q    chan *delayedPacket
	}
	newLane := func(reverse bool) *lane {
		l := &lane{link: newBenchLink(t, reverse), q: make(chan *delayedPacket, 8192)}
		wg.Go(func() {
			for {
				select {
				case <-ctx.Done():
					return
				case p := <-l.q:
					// Короткий nanosleep не занимает CPU и не группирует
					// пакеты в миллисекундные серии таймера Go.
					for wait := time.Until(p.due); wait > 0; wait = time.Until(p.due) {
						if wait > time.Millisecond {
							time.Sleep(wait - time.Millisecond)
							continue
						}
						ts := unix.NsecToTimespec(int64(wait))
						_ = unix.Nanosleep(&ts, nil)
					}
					if _, err := p.socket.WriteToUDPAddrPort(p.b[:p.n], p.dest); err != nil {
						fail(err)
						return
					}
					pool.Put(p)
				}
			}
		})
		return l
	}
	// Встречный и прямой трафик теряют пакеты независимо.
	// Доля перестановки обгоняет фиксированную задержку линии.
	reorder := benchInt(t, "XS_REORDER", 0)
	if reorder > 100 {
		t.Fatal("XS_REORDER должен быть в пределах 0…100")
	}
	upload := os.Getenv("XS_UPLOAD") == "1"
	up, down := newLane(!upload), newLane(upload)
	defer func() {
		stop()
		for _, c := range sockets {
			c.Close()
		}
		wg.Wait()
		fmt.Printf("Peak us down %d up %d\n", down.link.peak.Microseconds(), up.link.peak.Microseconds())
		fmt.Printf("UDP policer %d\n", down.link.dropped.Load()+up.link.dropped.Load())
	}()
	route := func(l *lane, c *net.UDPConn, dest netip.AddrPort, b []byte, sz int) {
		l.Lock()
		defer l.Unlock()
		now := time.Now()
		for off := 0; off < len(b); off += sz {
			data := b[off:min(len(b), off+sz)]
			at, ok := l.link.schedule(now, len(data)+28)
			if !ok {
				continue
			}
			if reorder > 0 && l.link.rng.IntN(100) < reorder {
				if _, err := c.WriteToUDPAddrPort(data, dest); err != nil {
					fail(err)
					return
				}
				continue
			}
			p := pool.Get().(*delayedPacket)
			p.socket, p.dest, p.due = c, dest, at
			p.n = copy(p.b[:], data)
			select {
			case l.q <- p:
			default:
				pool.Put(p)
				fail(fmt.Errorf("переполнение очереди задержки"))
				return
			}
		}
	}
	clients := make(map[netip.AddrPort]*net.UDPConn)
	paths := benchInt(t, "XS_CONNS", 1)
	if err = os.WriteFile(filepath.Join(dir, "port"), []byte(strconv.Itoa(front.LocalAddr().(*net.UDPAddr).Port)), 0600); err != nil {
		t.Fatal(err)
	}
	fail(readBenchUDP(front, func(client netip.AddrPort, b []byte, sz int) {
		c := clients[client]
		if c == nil {
			if len(clients) >= paths {
				t.Fatal("лишнее соединение QUIC")
			}
			c = open()
			clients[client] = c
			wg.Go(func() {
				fail(readBenchUDP(c, func(from netip.AddrPort, data []byte, size int) {
					if from == server {
						route(down, front, client, data, size)
					}
				}))
			})
		}
		route(up, c, server, b, sz)
	}))
}

func readBenchUDP(c *net.UDPConn, handle func(netip.AddrPort, []byte, int)) error {
	var b [65536]byte
	var ctrl [128]byte
	for {
		n, x, _, addr, err := c.ReadMsgUDPAddrPort(b[:], ctrl[:])
		if err != nil {
			return err
		}
		sz := n
		if x > 0 {
			msgs, err := unix.ParseSocketControlMessage(ctrl[:x])
			if err != nil {
				return err
			}
			for _, m := range msgs {
				if m.Header.Level == unix.IPPROTO_UDP && m.Header.Type == unix.UDP_GRO && len(m.Data) >= 2 {
					sz = int(binary.NativeEndian.Uint16(m.Data))
				}
			}
		}
		if sz > 2048 || sz == 0 {
			return fmt.Errorf("размер датаграммы %d", sz)
		}
		handle(addr, b[:n], sz)
	}
}
