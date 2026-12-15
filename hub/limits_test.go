package hub

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/transport"
)

func TestHandshakeSlots(t *testing.T) {
	h := &Hub{}
	a := h.pool()
	for range a.stats.Limit {
		p := h.reserveHandshake(netip.Addr{}, time.Now(), true, nil)
		if p == nil {
			t.Fatal("ранний отказ")
		}
		defer p.release()
	}
	if p := h.reserveHandshake(netip.Addr{}, time.Now(), true, nil); p != nil {
		t.Fatal("предел превышен")
	}
	if a.snapshot().Pool != 1 {
		t.Fatal(a.snapshot())
	}
}

func TestAdmissionFairness(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &Hub{}
		a := h.pool()
		a.stats.Limit = 16
		ip := netip.MustParseAddr("192.0.2.10")
		if remoteIP(&net.TCPAddr{IP: net.IPv4(192, 0, 2, 10)}) != ip || remoteIP(&net.UDPAddr{IP: net.ParseIP("::ffff:192.0.2.10")}) != ip {
			t.Fatal("адреса TCP и QUIC не совпали")
		}
		v6 := netip.MustParseAddr("2001:db8:1::1")
		evicted := make(chan int, 32)
		add := func(id int, ip netip.Addr) *handshake {
			p := h.reserveHandshake(ip, time.Now(), id%2 == 1, func() { evicted <- id })
			if p == nil {
				t.Fatal("ранний отказ", id)
			}
			time.Sleep(time.Millisecond)
			return p
		}
		first := add(0, ip)
		old := add(1, v6)
		for i := range 3 {
			add(i+2, v6.Next())
		}
		for i := range 3 {
			add(i+5, ip.Next())
		}
		if a.retry() {
			t.Fatal("Retry на половине пула")
		}
		add(8, ip.Next().Next())
		if !a.retry() {
			t.Fatal("не включился Retry")
		}
		if h.reserveHandshake(v6.Next().Next(), time.Now(), false, nil) != nil {
			t.Fatal("не соблюдён /64")
		}
		for i := 9; i < 16; i++ {
			add(i, netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 10)}))
		}
		p := add(16, netip.MustParseAddr("2001:db8:2::1"))
		synctest.Wait()
		if len(evicted) != 1 || <-evicted != 1 || old.release() {
			t.Fatal("не вытеснен старейший у самого занятого адреса")
		}
		if !p.release() || p.release() || !first.release() {
			t.Fatal("повторная выдача слота")
		}
		if s := a.snapshot(); s.Pool != 1 || s.Address != 1 || s.Pending != 14 || s.Evicted != 1 {
			t.Fatal(s)
		}
		time.Sleep(4 * time.Second)
		synctest.Wait()
		if s := a.snapshot(); s.Timeout != 14 || s.Pending != 0 || a.retry() {
			t.Fatal(s)
		}
	})
}

func TestAdmissionBucketAndHistory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &Hub{}
		a := h.pool()
		ip := netip.MustParseAddr("192.0.2.1")
		take := func() *handshake { return h.reserveHandshake(ip, time.Now(), false, func() {}) }
		for range 20 {
			if p := take(); p == nil || !p.release() {
				t.Fatal("не хватает запаса")
			}
		}
		time.Sleep(99 * time.Millisecond)
		if take() != nil {
			t.Fatal("слишком быстрый возврат")
		}
		time.Sleep(time.Millisecond)
		held := take()
		if held == nil {
			t.Fatal("нет пополнения")
		}
		for range sourceHistory + 10 {
			ip = ip.Next()
			take().release()
		}
		if len(a.sources) != sourceHistory+1 || a.sources[held.ip] != held.src {
			t.Fatal("история", len(a.sources))
		}
		held.release()
		if len(a.sources) != sourceHistory {
			t.Fatal("история", len(a.sources))
		}
	})
	if pendingLimit(1, 1<<30) != 48 || pendingLimit(8, 1<<30) != 128 || pendingLimit(8, 4<<30) != 160 || pendingLimit(1, 64<<20) != 16 || pendingLimit(128, 16<<30) != 512 {
		t.Fatal("размер пула")
	}
}

func TestAdmissionPriority(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &Hub{}
		a := h.pool()
		a.stats.Limit = 16
		ip := netip.MustParseAddr("192.0.2.1")
		add := func(addr netip.Addr) *handshake {
			p := h.reserveHandshake(addr, time.Now(), false, func() {})
			if p == nil {
				t.Fatal("нет места", addr)
			}
			return p
		}
		if !add(ip).finish(true) {
			t.Fatal("первый вход")
		}
		for i := range 16 {
			addr := ip
			if i >= 4 {
				addr = netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 10)})
			}
			add(addr)
		}
		if add(ip).admit(true, false) {
			t.Fatal("неверный жетон дал приоритет")
		}
		p := add(ip)
		if !p.admit(true, true) {
			t.Fatal("нет приоритета")
		}
		if s := a.snapshot(); s.Pending != 16 || s.Priority != 1 || s.Pool != 0 || s.InvalidToken != 1 || s.Address != 1 {
			t.Fatal(s)
		}
		add(ip.Next())
		if !p.finish(true) {
			t.Fatal("вытеснен приоритетный пир")
		}
		if !add(ip.Next()).admit(true, false) {
			t.Fatal("при смене IP обычный вход должен работать")
		}
		time.Sleep(4 * time.Second)
		synctest.Wait()
		if s := a.snapshot(); s.Pending+s.Priority+s.Checking != 0 || s.Promoted != 1 || s.InvalidToken != 2 {
			t.Fatal(s)
		}
	})
}

func TestAdmissionDeadlines(t *testing.T) {
	for _, stage := range []string{"silent", "partial", "confirm", "quic"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				st := newStand(t)
				h := st.h
				server, client := net.Pipe()
				defer client.Close()
				p := h.reserveHandshake(netip.Addr{}, time.Now(), stage == "quic", func() { server.Close() })
				done := make(chan struct{})
				go func() { defer close(done); h.serveStream(t.Context(), server, p, 0) }()
				time.Sleep(2 * time.Second)
				want := 3 * time.Second
				switch stage {
				case "partial":
					if _, e := client.Write([]byte{22, 3, 3, 0, 128, 1}); e != nil {
						t.Fatal(e)
					}
				case "confirm", "quic":
					priv, _ := standKeypair(t, 1)
					_, pub := standKeypair(t, 2)
					hs := new(noise.HS)
					defer hs.Wipe()
					msg, e := hs.ClientHello(priv, pub, "localhost", 1439, 0, true, false, nil)
					if e != nil {
						t.Fatal(e)
					}
					if _, e = client.Write(msg); e != nil {
						t.Fatal(e)
					}
					if _, e = client.Read(make([]byte, 4096)); e != nil {
						t.Fatal(e)
					}
					// Вне нагрузки TCP получает relaxedTimeout от первой записи (через 2 с).
					want = 2*time.Second + relaxedTimeout
					if stage == "quic" {
						want = 4 * time.Second
					}
				}
				<-done
				if elapsed := time.Since(p.start); elapsed != want {
					t.Fatal(elapsed, want)
				}
				if s := h.pool().snapshot(); s.Pending != 0 || s.Timeout != 1 {
					t.Fatal(s)
				}
			})
		})
	}
}

func TestAdmissionQUICNoStream(t *testing.T) {
	h := &Hub{}
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	l, err := h.listenQUIC("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h.wg.Go(func() { h.quicServe(ctx, l) })
	defer func() { cancel(); h.wg.Wait() }()
	nc, err := transport.Dial(ctx, l.Addr().String(), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	if s := h.pool().snapshot(); s.Pending != 1 || s.Retry != 0 {
		t.Fatal(s)
	}
	for h.pool().snapshot().Pending != 0 && ctx.Err() == nil {
		time.Sleep(10 * time.Millisecond)
	}
	if s := h.pool().snapshot(); s.Pending != 0 || s.Timeout != 1 {
		t.Fatal(s)
	}
}
