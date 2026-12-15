//go:build xtunbench

package hub

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestUDPDelay запускается в отдельном процессе для одного внешнего
// соединения QUIC. Обе очереди работают только на loopback.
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
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadBuffer(4 << 20)
	c.SetWriteBuffer(4 << 20)
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	// При поддержке UDP GRO разбираем склеенные сегменты отдельно.
	if err = raw.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 1) }); err != nil {
		t.Fatal(err)
	}
	type datagram struct {
		b    [2048]byte
		n    int
		dest netip.AddrPort
		due  time.Time
	}
	pool := sync.Pool{New: func() any { return new(datagram) }}
	var client netip.AddrPort
	var due [2]time.Time
	var q [2]chan *datagram
	for i := range q {
		q[i] = make(chan *datagram, 8192)
		go func() {
			for v := range q[i] {
				// Обычный Sleep на последние микросекунды собирает десятки
				// датаграмм в один всплеск.
				if wait := time.Until(v.due); wait > time.Millisecond {
					time.Sleep(wait - time.Millisecond)
				}
				for time.Until(v.due) > 0 {
					runtime.Gosched()
				}
				if _, e := c.WriteToUDPAddrPort(v.b[:v.n], v.dest); e != nil {
					t.Error(e)
					c.Close()
					return
				}
				pool.Put(v)
			}
		}()
	}
	if err = os.WriteFile(filepath.Join(dir, "port"), []byte(strconv.Itoa(c.LocalAddr().(*net.UDPAddr).Port)), 0600); err != nil {
		t.Fatal(err)
	}
	var b [65536]byte
	var ctrl [128]byte
	for {
		n, x, _, addr, e := c.ReadMsgUDPAddrPort(b[:], ctrl[:])
		if e != nil {
			t.Fatal(e)
		}
		lane, dest := 0, server
		if addr == server {
			lane = 1
			dest = client
		} else if !client.IsValid() {
			client = addr
		} else if addr != client {
			continue
		}
		sz := n
		if x > 0 {
			msgs, e := unix.ParseSocketControlMessage(ctrl[:x])
			if e != nil {
				t.Fatal(e)
			}
			for _, m := range msgs {
				if m.Header.Level == unix.IPPROTO_UDP && m.Header.Type == unix.UDP_GRO {
					sz = int(binary.NativeEndian.Uint16(m.Data))
				}
			}
		}
		if sz > 2048 || sz == 0 {
			t.Fatal("размер датаграммы", sz)
		}
		at := time.Now().Add(13 * time.Millisecond)
		for off := 0; off < n; off += sz {
			p := pool.Get().(*datagram)
			p.n = copy(p.b[:], b[off:min(n, off+sz)])
			p.dest = dest
			if at.After(due[lane]) {
				due[lane] = at
			}
			due[lane] = due[lane].Add(time.Duration(p.n+28) * 8 * time.Nanosecond)
			p.due = due[lane]
			select {
			case q[lane] <- p:
			default:
				t.Fatal("переполнение очереди задержки")
			}
		}
	}
}
