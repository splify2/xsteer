package hub

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/transport"
	"github.com/splify2/xsteer/xlink"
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

func fillAdmission(t *testing.T, h *Hub, n int) {
	t.Helper()
	for i := range n {
		ip := netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)})
		p := h.reserveHandshake(ip, time.Now(), false, func() {})
		if p == nil {
			t.Fatal("не удалось занять фоновое место", i)
		}
		t.Cleanup(func() { p.release() })
	}
}

func TestAdmissionDeviceBurst(t *testing.T) {
	for _, tc := range []struct {
		name string
		busy int
	}{{"idle", 0}, {"60%", 24}} {
		t.Run(tc.name, func(t *testing.T) {
			h := newStand(t).h
			a := h.pool()
			a.stats.Limit = 40
			fillAdmission(t, h, tc.busy)
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			h.wg.Go(func() { h.streamServe(ctx, ln) })
			defer func() { cancel(); h.wg.Wait() }()

			// Все восемь соединений одного ключа держим до подтверждения IK.
			// Проверяем именно приём, до распределения рабочих слотов xtun.
			priv, _ := standKeypair(t, 1)
			_, pub := standKeypair(t, 2)
			var wg sync.WaitGroup
			for i := range 8 {
				wg.Go(func() {
					nc, err := net.DialTimeout("tcp4", ln.Addr().String(), 2*time.Second)
					if err != nil {
						t.Error(err)
						return
					}
					t.Cleanup(func() { nc.Close() })
					nc.SetDeadline(time.Now().Add(2 * time.Second))
					hs := new(noise.HS)
					defer hs.Wipe()
					msg, err := hs.ClientHello(priv, pub, "localhost", 1439, i%4, true, false, nil)
					if err == nil {
						_, err = nc.Write(msg)
					}
					if err == nil {
						var hdr [1]byte
						if _, err = nc.Read(hdr[:]); err == nil && hdr[0] != 0x16 {
							t.Errorf("ответ IK %x", hdr)
						}
					}
					if err != nil {
						t.Error(err)
					}
				})
			}
			wg.Wait()
			if s := a.snapshot(); s.Pending != tc.busy+8 || s.Address != 0 || s.Pool != 0 {
				t.Fatal(s)
			}
		})
	}
}

func TestAdmissionLoadThreshold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &Hub{}
		a := h.pool()
		a.stats.Limit = 48
		ip := netip.MustParseAddr("192.0.2.1")
		take := func() *handshake { return h.reserveHandshake(ip, time.Now(), false, nil) }
		for range 50 {
			if p := take(); p == nil || !p.release() {
				t.Fatal("адресное ведро сработало без нагрузки", a.snapshot())
			}
		}
		for range 24 {
			p := take()
			if p == nil {
				t.Fatal("адресный предел сработал до половины пула", a.snapshot())
			}
			defer p.release()
		}
		for range 2 {
			p := take()
			if p == nil || take() != nil || !p.release() {
				t.Fatal("переход через половину пула", a.snapshot())
			}
		}
		if s := a.snapshot(); s.Address != 2 || s.Pending != 24 {
			t.Fatal(s)
		}
	})
}

func TestAdmissionFairness(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &Hub{}
		a := h.pool()
		a.stats.Limit = 2 * sourceLimit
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
		for i := range sourceLimit - 2 {
			add(i+2, v6.Next())
		}
		if a.retry() {
			t.Fatal("Retry на половине пула")
		}
		add(sourceLimit, v6.Next())
		if !a.retry() {
			t.Fatal("не включился Retry")
		}
		if h.reserveHandshake(v6.Next().Next(), time.Now(), false, nil) != nil {
			t.Fatal("не соблюдён /64")
		}
		for i := sourceLimit + 1; i < 2*sourceLimit; i++ {
			add(i, netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 10)}))
		}
		p := add(2*sourceLimit, netip.MustParseAddr("2001:db8:2::1"))
		synctest.Wait()
		if len(evicted) != 1 || <-evicted != 1 || old.release() {
			t.Fatal("не вытеснен старейший у самого занятого адреса")
		}
		if !p.release() || p.release() || !first.release() {
			t.Fatal("повторная выдача слота")
		}
		if s := a.snapshot(); s.Pool != 1 || s.Address != 1 || s.Pending != 2*sourceLimit-2 || s.Evicted != 1 {
			t.Fatal(s)
		}
		time.Sleep(4 * time.Second)
		synctest.Wait()
		if s := a.snapshot(); s.Timeout != 2*sourceLimit-2 || s.Pending != 0 || a.retry() {
			t.Fatal(s)
		}
	})
}

func TestAdmissionBucketAndHistory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &Hub{}
		a := h.pool()
		a.stats.Limit = 16
		const busy = 9
		fillAdmission(t, h, busy)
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
		if len(a.sources) != sourceHistory+busy+1 || a.sources[held.ip] != held.src {
			t.Fatal("история", len(a.sources))
		}
		held.release()
		if len(a.sources) != sourceHistory+busy {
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
		a.stats.Limit = 2 * sourceLimit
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
		for i := range 2 * sourceLimit {
			addr := ip
			if i >= sourceLimit {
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
		if s := a.snapshot(); s.Pending != 2*sourceLimit || s.Priority != 1 || s.Pool != 0 || s.InvalidToken != 1 || s.Address != 1 {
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

func TestAdmissionReconnectBurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &Hub{opt: Options{Conf: &conf.Conf{Provider: true}}}
		a := h.pool()
		a.stats.Limit = 40
		fillAdmission(t, h, 24)
		ip := netip.MustParseAddr("192.0.2.1")
		add := func() *handshake {
			p := h.reserveHandshake(ip, time.Now(), false, func() {})
			if p == nil {
				t.Fatal("отказ до проверки жетона", a.snapshot())
			}
			return p
		}
		for range 20 {
			add().release()
		}
		// После перезапуска хаба или вытеснения из истории адреса может не
		// быть среди знакомых. Жетон по-прежнему проверяется по ключу и IP.
		if add().admit(false, false) || add().admit(true, false) {
			t.Fatal("без действительного жетона обошли ведро")
		}
		if p := add(); !p.admit(true, true) || !p.finish(true) {
			t.Fatal("верный жетон не прошёл с пустым ведром")
		}
		for round := range 3 {
			var pending [8]*handshake
			for i := range pending {
				pending[i] = add()
			}
			for _, p := range pending {
				if !p.admit(true, true) {
					t.Fatal("адресный предел для верного жетона", a.snapshot())
				}
			}
			if round == 0 {
				// Заполняем весь приоритет. Следующий жетон даёт право
				// на обычное место, даже если ведро пусто.
				for range 2 {
					p := add()
					if !p.admit(true, true) {
						t.Fatal("нет приоритета")
					}
					defer p.release()
				}
				p := add()
				if !p.admit(true, true) || p.lane != regular || !p.finish(true) {
					t.Fatal("не сработал возврат в обычный пул", a.snapshot())
				}
			}
			for _, p := range pending {
				if !p.finish(true) {
					t.Fatal("потеряно место")
				}
			}
		}
		if s := a.snapshot(); s.Address != 2 || s.InvalidToken != 1 || s.Pool != 0 || s.Checking != 0 || s.Priority != 2 || s.Pending != 24 {
			t.Fatal(s)
		}
	})
}

type admissionPolicy struct {
	Policy
	mu    sync.Mutex
	trust provider.Trust
	raw   []byte
}

func (p *admissionPolicy) Directory() (provider.Trust, []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.trust, p.raw
}

func TestAdmissionDirectory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		node := xlink.Node{Key: [32]byte{1}, Addr: netip.MustParseAddrPort("192.0.2.1:443"), Modes: 3}
		dir := xlink.Directory{End: uint64(time.Now().Unix()) + 600, Nodes: []xlink.Node{node}}
		raw, err := dir.Sign(priv)
		if err != nil {
			t.Fatal(err)
		}
		pol := &admissionPolicy{trust: provider.Trust{Root: [32]byte(pub)}, raw: raw}
		h := &Hub{opt: Options{Conf: &conf.Conf{Provider: true}, Policy: pol}}
		a := h.pool()
		a.stats.Limit = 80
		fillAdmission(t, h, 48)
		ctx, cancel := context.WithCancel(t.Context())
		h.watchAdmissionDirectory(ctx)
		defer func() { cancel(); h.wg.Wait() }()
		ip := node.Addr.Addr()
		evicted := make(chan struct{}, 32)
		for i := range 32 {
			p := h.reserveHandshake(ip, time.Now(), i%2 == 0, func() { evicted <- struct{}{} })
			if p == nil || !p.admit(false, false) {
				t.Fatal("узел отсечён по адресу", i, a.snapshot())
			}
			defer p.release()
		}
		p := h.reserveHandshake(ip.Next(), time.Now(), false, func() {})
		if p == nil {
			t.Fatal("нет места для нового адреса")
		}
		defer p.release()
		synctest.Wait()
		if s := a.snapshot(); s.Address != 0 || s.Pending != 80 || s.Priority+s.Checking != 0 || s.Evicted != 1 || len(evicted) != 0 {
			t.Fatal(s)
		}
		pol.mu.Lock()
		pol.trust.Blocked = map[[32]byte]bool{node.Key: true}
		pol.mu.Unlock()
		time.Sleep(time.Second)
		synctest.Wait()
		if p := h.reserveHandshake(ip, time.Now(), false, nil); p != nil && p.admit(false, false) {
			t.Fatal("исключение осталось после отзыва")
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
					// Вне нагрузки TCP и QUIC получают relaxedTimeout от первой записи (через 2 с).
					want = 2*time.Second + relaxedTimeout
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
