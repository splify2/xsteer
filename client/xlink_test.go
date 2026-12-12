package client

import (
	"net/netip"
	"testing"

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
	paths := candidates(home, home, list, 5, 0)
	if len(paths) != 3 || paths[0].Transport != 1 || paths[1].Key[0] != 2 || paths[1].Transport != 2 || paths[2].Addr.Port() != 8443 {
		t.Fatal(paths)
	}
	paths = candidates(home, home, list, 5, 1)
	if paths[1].Addr.Port() != 8443 || paths[2].Key[0] != 2 || paths[2].Transport != 1 {
		t.Fatal(paths)
	}
	if paths = candidates(home, home, list, 10, 1); len(paths) != 1 {
		t.Fatal("устаревший вход", paths)
	}
}
