//go:build netem

package transport

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cubic "github.com/sagernet/sing-quic/congestion_meta1"
	"golang.org/x/sys/unix"
)

// Только в отдельном сетевом пространстве стенда. Скрипт задаёт netem на lo.
func TestNetem(t *testing.T) {
	loss := os.Getenv("XS_LOSS")
	if loss != "1" && loss != "5" {
		t.Skip("нет стенда")
	}
	for _, proto := range []string{"tcp", "quic"} {
		for _, cc := range []string{"cubic", "bbr", "brutal"} {
			for _, n := range []int{1, 4} {
				t.Run(fmt.Sprintf("%s-%s-%d", proto, cc, n), func(t *testing.T) {
					if out, e := exec.Command("tc", "qdisc", "replace", "dev", "lo", "root", "netem", "limit", "2000", "delay", "25ms", "loss", loss+"%", "rate", "100mbit").CombinedOutput(); e != nil {
						t.Fatalf("%v %s", e, out)
					}
					defer exec.Command("tc", "qdisc", "del", "dev", "lo", "root").Run()
					var tx, rx []net.Conn
					for range n {
						a, b := benchPair(t, proto, cc, n)
						defer a.Close()
						defer b.Close()
						tx = append(tx, a)
						rx = append(rx, b)
					}
					var wg sync.WaitGroup
					var received atomic.Int64
					const warmup = time.Second
					const sample = 6 * time.Second
					begin := time.Now().Add(warmup)
					end := begin.Add(sample)
					for i := range n {
						a, b := tx[i], rx[i]
						a.SetWriteDeadline(end)
						b.SetReadDeadline(end)
						wg.Go(func() {
							buf := make([]byte, 32768)
							for {
								if _, e := a.Write(buf); e != nil {
									if time.Until(end) > time.Millisecond {
										t.Error(e)
									}
									return
								}
							}
						})
						wg.Go(func() {
							buf := make([]byte, 32768)
							for {
								size, e := b.Read(buf)
								if time.Now().After(begin) {
									received.Add(int64(size))
								}
								if e != nil {
									if time.Until(end) > time.Millisecond {
										t.Error(e)
									}
									return
								}
							}
						})
					}
					wg.Wait()
					if received.Load() == 0 {
						t.Fatal("нет доставки")
					}
					fmt.Printf("RESULT %s %s %s %d %.3f\n", loss, proto, cc, n, float64(received.Load())*8/sample.Seconds()/1e6)
				})
			}
		}
	}
}
func benchPair(t *testing.T, proto, cc string, n int) (net.Conn, net.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	addr := "127.0.0.1:0"
	if proto == "tcp" {
		l, e := net.Listen("tcp4", addr)
		if e != nil {
			t.Fatal(e)
		}
		defer l.Close()
		b, e := (&net.Dialer{}).DialContext(ctx, "tcp4", l.Addr().String())
		if e != nil {
			t.Fatal(e)
		}
		a, e := l.Accept()
		if e != nil {
			t.Fatal(e)
		}
		if cc != "cubic" {
			checkSender(t, a, cc, n)
			return a, b
		}
		raw, e := a.(*net.TCPConn).SyscallConn()
		if e != nil {
			t.Fatal(e)
		}
		if er := raw.Control(func(fd uintptr) { e = unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, cc) }); er != nil || e != nil {
			t.Fatal(er, e)
		}
		return a, b
	}
	l, e := Listen(addr, 0)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	b, e := Dial(ctx, l.Addr().String(), nil, 0)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = b.Write([]byte{1}); e != nil {
		t.Fatal(e)
	}
	accept, e := l.Accept(ctx)
	if e != nil {
		t.Fatal(e)
	}
	a, e := accept(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = io.ReadFull(a, make([]byte, 1)); e != nil {
		t.Fatal(e)
	}
	q := a.(*conn).q
	switch cc {
	case "cubic":
		q.SetCongestionControl(cubic.NewCubicSender(cubic.DefaultClock{TimeFunc: time.Now}, q.InitialPacketSize(), false))
	default:
		checkSender(t, a, cc, n)
	}
	return a, b
}

func checkSender(t *testing.T, nc net.Conn, mode string, n int) {
	t.Helper()
	var rate uint32
	if mode == "brutal" {
		rate = 100_000 / uint32(n)
	}
	if got := Downlink(nc, rate); got != mode {
		t.Fatalf("запрошен %s, доступен %s", mode, got)
	}
}
