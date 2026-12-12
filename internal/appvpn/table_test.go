package appvpn

import (
	"bytes"
	"net/netip"
	"sync"
	"testing"
	"time"
)

var (
	vpn    = netip.MustParseAddr("10.77.0.7")
	local  = netip.MustParseAddrPort("192.168.0.2:55555")
	remote = netip.MustParseAddrPort("203.0.113.1:443")
	nic    = Interface{12, 34}
)

func packet(k Key, n int) []byte {
	b := make([]byte, n)
	b[0], b[8], b[9] = 0x45, 64, k.Proto
	be.PutUint16(b[2:], uint16(n))
	if k.Proto == TCP {
		b[32] = 0x50
	} else {
		be.PutUint16(b[24:], uint16(n-20))
	}
	rewrite(b, k.Local, false)
	rewrite(b, k.Remote, true)
	return b
}
func valid(t *testing.T, b []byte) {
	t.Helper()
	if finish(sum(b[:20], 0)) != 0 || finish(sum(b[12:], uint32(len(b)-20)+uint32(b[9]))) != 0 {
		t.Fatal("контрольные суммы")
	}
}
func TestДваИнтерфейса(t *testing.T) {
	for _, proto := range []byte{TCP, UDP} {
		now := time.Now()
		tab := NewTable(vpn)
		var replies [][]byte
		for i, ap := range []netip.AddrPort{local, netip.MustParseAddrPort("192.168.0.3:55555")} {
			orig := Key{ap, remote, proto}
			tab.Observe(Event{orig, 1, 1, 10, false}, Tunnel, now)
			b := packet(orig, 121)
			b[120] = 0xab
			k, ok := Parse(b)
			if !ok || k != orig || tab.Outbound(b, k, Interface{uint32(i + 1), 0}, 20, 1400, now) != Tunnel {
				t.Fatal(k)
			}
			valid(t, b)
			tx, ok := Parse(b)
			if !ok || tx.Local.Addr() != vpn || tx.Remote != remote {
				t.Fatal(tx)
			}
			replies = append(replies, packet(Key{remote, tx.Local, proto}, 81))
		}
		if bytes.Equal(replies[0], replies[1]) {
			t.Fatal("конфликт портов")
		}
		for i, r := range replies {
			forged := bytes.Clone(r)
			forged[12] ^= 1
			if _, ok := tab.Inbound(forged, now); ok {
				t.Fatal("чужой адрес")
			}
			got, ok := tab.Inbound(r, now)
			if !ok || got.Index != uint32(i+1) || r[19] != byte(i+2) || be.Uint16(r[22:]) != local.Port() {
				t.Fatal(got, r)
			}
			valid(t, r)
		}
	}
}
func TestСменаВладельца(t *testing.T) {
	tab := NewTable(vpn)
	now := time.Now()
	k := Key{local, remote, UDP}
	b := packet(k, 100)
	out := func(stamp int64, mtu int) Action { return tab.Outbound(b, k, nic, stamp, mtu, now) }
	if out(5, 1400) != Drop {
		t.Fatal("неизвестный поток")
	}
	tab.Observe(Event{k, 1, 11, 1, false}, Direct, now)
	if out(2, 0) != Direct || !bytes.Equal(b, packet(k, 100)) {
		t.Fatal("прямой выход")
	}
	tab.Observe(Event{k, 2, 22, 10, false}, Tunnel, now)
	tab.Observe(Event{k, 1, 11, 11, true}, Drop, now)
	if out(8, 1400) != Drop || out(12, 0) != Drop || out(13, 1400) != Tunnel {
		t.Fatal("обрыв")
	}
	tx, _ := Parse(b)
	reply := packet(Key{remote, tx.Local, UDP}, 110)
	tab.Observe(Event{k, 2, 22, 14, true}, Drop, now)
	tab.Observe(Event{k, 2, 22, 13, false}, Direct, now)
	if _, ok := tab.Inbound(reply, now); ok || out(15, 1400) != Drop {
		t.Fatal("закрытие")
	}
	tab.Sweep(now.Add(time.Hour))
	if _, ok := tab.Lookup(k, 0); ok || len(tab.reverse) != 0 {
		t.Fatal("сборка мусора")
	}
	tab.limit = 0
	tab.Observe(Event{k, 1, 1, 20, false}, Direct, now)
	if out(22, 1400) != Drop {
		t.Fatal("переполнение")
	}
}
func TestПолитикаПакетов(t *testing.T) {
	now := time.Now()
	tab := NewTable(vpn)
	b := make([]byte, 48)
	b[0], b[5], b[6], b[45] = 0x60, 8, UDP, 8
	b[8], b[24] = 0x20, 0x30
	be.PutUint16(b[40:], 55555)
	be.PutUint16(b[42:], 443)
	k, ok := Parse(b)
	if !ok {
		t.Fatal(k)
	}
	tab.Observe(Event{Key: k}, Tunnel, now)
	if tab.Outbound(b, k, nic, 0, 1400, now) != Drop {
		t.Fatal("IPv6")
	}
	tab.Observe(Event{Key: k}, Direct, now)
	if tab.Outbound(b, k, nic, 0, 1400, now) != Direct {
		t.Fatal("IPv6 напрямую")
	}
	for _, port := range []uint16{53, 853, 5353, 5355, 137} {
		k = Key{local, netip.AddrPortFrom(remote.Addr(), port), UDP}
		tab.Observe(Event{Key: k}, Tunnel, now)
		want := Drop
		if port == 53 {
			want = DNS
		}
		if action := tab.Outbound(packet(k, 120), k, nic, 0, 1400, now); action != want {
			t.Fatal(port, action)
		}
		k.Proto = TCP
		tab.Observe(Event{Key: k}, Tunnel, now)
		if action := tab.Outbound(packet(k, 120), k, nic, 0, 1400, now); action != want {
			t.Fatal(port, action)
		}
	}
}
func FuzzПакет(f *testing.F) {
	f.Add(packet(Key{local, remote, TCP}, 120))
	f.Add(packet(Key{local, remote, UDP}, 120))
	f.Fuzz(func(t *testing.T, b []byte) {
		k, ok := Parse(b)
		if ok && k.Local.Addr().Is4() {
			rewrite(b, netip.AddrPortFrom(vpn, 2000), true)
			valid(t, b)
		}
	})
}
func BenchmarkNAT(b *testing.B) {
	k := Key{local, remote, UDP}
	orig := packet(k, 1200)
	tab := NewTable(vpn)
	now := time.Now()
	tab.Observe(Event{Key: k}, Tunnel, now)
	pkt := bytes.Clone(orig)
	tab.Outbound(pkt, k, nic, 0, 1400, now)
	tx, _ := Parse(pkt)
	reply := packet(Key{remote, tx.Local, UDP}, 1200)
	b.ReportAllocs()
	b.SetBytes(2400)
	for b.Loop() {
		copy(pkt, orig)
		k, _ := Parse(pkt)
		if tab.Outbound(pkt, k, nic, 0, 1400, now) != Tunnel {
			b.Fatal()
		}
		copy(pkt, reply)
		if _, ok := tab.Inbound(pkt, now); !ok {
			b.Fatal()
		}
	}
}

func sum(b []byte, n uint32) uint32 {
	for len(b) >= 2 {
		n += uint32(be.Uint16(b))
		b = b[2:]
	}
	if len(b) != 0 {
		n += uint32(b[0]) << 8
	}
	return n
}
func finish(n uint32) uint16 {
	for n > 65535 {
		n = n>>16 + n&65535
	}
	return ^uint16(n)
}

func TestПовторПортаUDP(t *testing.T) {
	tab := NewTable(vpn)
	k := Key{local, remote, UDP}
	now := time.Now()
	tab.Observe(Event{k, 1, 1, 10, false}, Direct, now)
	bind := Event{Key{Local: local, Proto: UDP}, 2, 2, 20, false}
	tab.Observe(bind, Drop, now)
	tab.Observe(Event{k, 1, 1, 15, false}, Direct, now)
	if _, known := tab.Lookup(k, 21); known {
		t.Fatal("устаревший владелец порта")
	}
	tab.Observe(Event{k, 2, 2, 22, false}, Tunnel, now)
	p := packet(k, 80)
	if tab.Outbound(p, k, nic, 23, 1400, now) != Tunnel {
		t.Fatal("смена владельца")
	}
	tx, _ := Parse(p)
	bind.Closed = true
	bind.Stamp = 24
	tab.Observe(bind, Drop, now)
	if _, ok := tab.Inbound(packet(Key{remote, tx.Local, UDP}, 80), now); ok {
		t.Fatal("ответ после закрытия порта")
	}
}

func TestОдновременнаяСменаПотоков(t *testing.T) {
	tab := NewTable(vpn)
	k := Key{local, remote, UDP}
	var wg sync.WaitGroup
	now := time.Now()
	for _, delta := range []int64{0, 1} {
		wg.Go(func() {
			for i := int64(1); i <= 1000; i++ {
				tab.Observe(Event{k, 7, 42, i*2 + delta, i%2 == 0}, Tunnel, now)
			}
		})
	}
	wg.Go(func() {
		for range 500 {
			b := packet(k, 100)
			switch tab.Outbound(b, k, nic, 0, 1400, now) {
			case Tunnel:
				out, _ := Parse(b)
				if out.Local.Addr() != vpn {
					t.Error(out)
					return
				}
				tab.Inbound(packet(Key{remote, out.Local, UDP}, 80), now)
			case Drop:
			default:
				t.Error("неожиданный выход")
				return
			}
			tab.Sweep(now)
		}
	})
	wg.Wait()
	if action, _ := tab.Lookup(k, 0); action != Drop || len(tab.reverse) != 0 {
		t.Fatal("последнее закрытие")
	}
}
