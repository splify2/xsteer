package client

import (
	"net/netip"
	"testing"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/xlink"
)

func TestEntryOrder(t *testing.T) {
	a := [32]byte{1}
	home := xlink.Path{Key: a, Addr: netip.MustParseAddrPort("192.0.2.1:443"), Transport: 2}
	list := xlink.Directory{Start: 5, End: 10, Nodes: []xlink.Node{
		{Key: a, Addr: netip.MustParseAddrPort("192.0.2.1:8443"), Modes: 1, Rate: 10000},
		{Key: [32]byte{2}, Addr: netip.MustParseAddrPort("192.0.2.2:443"), Modes: 3, Rate: 40000},
		{Key: [32]byte{3}, Addr: netip.MustParseAddrPort("192.0.2.3:443"), Modes: 3, Rate: 60000, Load: 100},
	}}
	paths := candidates(home, home, list, 5, 0, 20000)
	if len(paths) != 3 || paths[0].Transport != 1 || paths[1].Key[0] != 2 || paths[1].Transport != 2 || paths[2].Addr.Port() != 8443 {
		t.Fatal(paths)
	}
	paths = candidates(home, home, list, 5, 1, 20000)
	if paths[1].Addr.Port() != 8443 || paths[2].Key[0] != 2 || paths[2].Transport != 1 {
		t.Fatal(paths)
	}
	if paths = candidates(home, home, list, 10, 1, 0); len(paths) != 1 {
		t.Fatal("устаревший вход", paths)
	}
}

func TestCatalogTransport(t *testing.T) {
	home := xlink.Path{Key: [32]byte{1}, Addr: netip.MustParseAddrPort("192.0.2.1:443"), Transport: 2}
	cfg := &conf.Conf{Provider: true, Peers: []conf.Peer{{Name: "aa.test.xst", Pub: home.Key}}}
	v := &catalog{cfg: cfg}
	for _, tc := range []struct {
		transport    string
		signed, want byte
	}{
		{"auto", 3, 3}, {"auto", 1, 1}, {"auto", 2, 2}, {"quic", 1, 0}, {"tcp", 2, 0}, {"quic", 3, 2}, {"tcp", 3, 1},
	} {
		cfg.Transport = tc.transport
		v.list = xlink.Directory{Start: 1, End: 10, Nodes: []xlink.Node{{Key: home.Key, Addr: home.Addr, Modes: tc.signed}}}
		if got := v.modes(home.Key); got != tc.want {
			t.Fatal(tc, got)
		}
		for _, p := range candidates(home, home, v.list, 5, 0, 20000) {
			if p.Transport&tc.signed == 0 {
				t.Fatal("не разрешён транспорт", p)
			}
		}
	}
	v.list.Nodes[0].Modes = 2
	v.list.Nodes[0].Addr = netip.MustParseAddrPort("192.0.2.1:8443")
	for _, p := range candidates(home, home, v.list, 5, 0, 20000) {
		if p.Transport != 2 {
			t.Fatal("маска при смене порта", p)
		}
	}
	v.list = xlink.Directory{}
	cfg.SignedNodes = []byte("XSN5")
	if v.modes(home.Key) != 0 {
		t.Fatal("выход отсутствует в каталоге")
	}
}

func TestEntryRankBounds(t *testing.T) {
	home := xlink.Path{Key: [32]byte{1}, Addr: netip.MustParseAddrPort("192.0.2.1:443"), Transport: 1}
	list := xlink.Directory{End: 10}
	for i, rate := range []uint32{1, ^uint32(0), ^uint32(0)} {
		list.Nodes = append(list.Nodes, xlink.Node{Key: [32]byte{byte(i + 2)}, Addr: netip.AddrPortFrom(home.Addr.Addr(), uint16(444+i)), Modes: 1, Rate: rate, RTT: ^uint32(0)})
	}
	idle := candidates(home, home, list, 5, 0, 0)
	if idle[1].Key[0] != 2 {
		t.Fatal("полоса изменила порядок в простое", idle)
	}
	got := candidates(home, home, list, 5, 0, 20000)
	if len(got) != 3 || got[1].Key[0] != 3 || got[2].Key[0] != 4 {
		t.Fatal(got)
	}
}

func TestPinAndReconnect(t *testing.T) {
	a := netip.MustParseAddrPort("192.0.2.1:443")
	b := netip.MustParseAddrPort("192.0.2.2:443")
	old := xlink.Route{Entry: b, Exit: b, Transport: 2, Sample: xlink.Sample{RTT: 80000}}
	c := Client{opt: Options{Pinned: true, Previous: old, Conf: &conf.Conf{Provider: true, Peers: []conf.Peer{{Name: "aa"}}}}, hub: hubInfo{addr: a.Addr().As4(), port: 443}}
	current := xlink.Path{Addr: a, Transport: 2}
	if c.allowed(b) || !c.allowed(a) {
		t.Fatal("закрепление")
	}
	p := &prepared{home: current, path: current, quality: xlink.Sample{RTT: 30000}}
	c.publish(0, p)
	before := c.routing.last(0)
	c.publish(0, &prepared{home: current, path: current, reason: xlink.Down})
	after, events := c.routing.snapshot()
	if len(events) != 1 || events[0].From != old || events[0].Reason != xlink.Manual || after.since != before.since || after.event != before.event {
		t.Fatal(events)
	}
	events[0].Reason = ""
	_, events = c.routing.snapshot()
	if events[0].Reason != xlink.Manual {
		t.Fatal("изменяемый снимок")
	}
}

func TestAutoPrefersDatagrams(t *testing.T) {
	c := Client{opt: Options{Conf: &conf.Conf{Transport: "auto", Provider: true, Peers: []conf.Peer{{}}}}}
	home := xlink.Path{Key: [32]byte{1}, Addr: netip.MustParseAddrPort("192.0.2.1:443"), Transport: 2}
	list := xlink.Directory{End: ^uint64(0), Nodes: []xlink.Node{{Key: home.Key, Addr: home.Addr, Modes: 3}, {Key: [32]byte{2}, Addr: netip.MustParseAddrPort("192.0.2.2:443"), Modes: 3}}}
	for i := range 4 {
		paths := c.alternatives(home, home, list, i, 1000, true)
		if len(paths) == 0 {
			t.Fatal("нет QUIC-входа")
		}
		for _, p := range paths {
			if p.Transport != 2 {
				t.Fatal(p)
			}
		}
	}
	if paths := c.alternatives(home, home, list, 0, 1000, false); len(paths) == 0 || paths[0].Transport != 1 {
		t.Fatal("нет резерва", paths)
	}
	if list.Nodes[1].Modes != 3 {
		t.Fatal("изменён каталог")
	}
}
