package transport

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Один клиент и один Accept. Потеря первого пакета в обе стороны,
// затем смена внешних IP и порта клиентского NAT в том же потоке.
func TestQUICLossAndRebind(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	l, e := Listen("127.0.0.1:0", 0)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	var wg sync.WaitGroup
	defer wg.Wait()
	socket := func(last byte) *net.UDPConn {
		c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, last)})
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	front := socket(1)
	defer front.Close()
	old := socket(2)
	defer old.Close()
	fresh := socket(3)
	defer fresh.Close()
	var dst atomic.Pointer[net.UDPAddr]
	var moved atomic.Bool
	relay := func(c *net.UDPConn, drop bool, send func([]byte)) {
		wg.Go(func() {
			b := make([]byte, 65535)
			for {
				n, a, e := c.ReadFromUDP(b)
				if e != nil {
					return
				}
				if c == front {
					dst.Store(a)
				}
				if drop {
					drop = false
					continue
				}
				send(b[:n])
			}
		})
	}
	relay(front, true, func(b []byte) {
		out := old
		if moved.Load() {
			out = fresh
		}
		_, _ = out.WriteTo(b, l.Addr())
	})
	reply := func(b []byte) {
		if a := dst.Load(); a != nil {
			_, _ = front.WriteToUDP(b, a)
		}
	}
	relay(old, true, func(b []byte) {
		if !moved.Load() {
			reply(b)
		}
	})
	relay(fresh, false, reply)
	accepted := make(chan net.Conn, 1)
	go func() {
		accept, err := l.Accept(ctx)
		if err != nil {
			accepted <- nil
			return
		}
		c, err := accept(ctx)
		if err == nil {
			accepted <- c
			return
		}
		accepted <- nil
	}()
	client, e := Dial(ctx, front.LocalAddr().String(), nil, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	end, _ := ctx.Deadline()
	client.SetDeadline(end)
	if _, e = client.Write([]byte{1}); e != nil {
		t.Fatal(e)
	}
	peer := <-accepted
	if peer == nil {
		t.Fatal("нет потока")
	}
	defer peer.Close()
	peer.SetDeadline(end)
	receive := func(c net.Conn, want byte) {
		var got [1]byte
		if _, e := io.ReadFull(c, got[:]); e != nil || got[0] != want {
			t.Fatalf("ожидали %d, получили %d: %v", want, got[0], e)
		}
	}
	receive(peer, 1)
	if _, e = peer.Write([]byte{2}); e != nil {
		t.Fatal(e)
	}
	receive(client, 2)
	moved.Store(true)
	for i := byte(3); i < 24; i++ {
		if _, e = client.Write([]byte{i}); e != nil {
			t.Fatal(e)
		}
		receive(peer, i)
		if peer.RemoteAddr().String() == fresh.LocalAddr().String() {
			if _, e = peer.Write([]byte{42}); e != nil {
				t.Fatal(e)
			}
			receive(client, 42)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("адрес не обновился")
}
