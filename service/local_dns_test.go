package service

import (
	"bytes"
	"github.com/splify2/xsteer/xlink"
	"net/netip"
	"testing"
)

func TestLocalZone(t *testing.T) {
	q := append([]byte{1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}, []byte("\x02AA\x03net\x03XST\x00\x00\x01\x00\x01")...)
	d := func() xlink.Directory {
		return xlink.Directory{Nodes: []xlink.Node{{Name: "aa.net.xst", IPv4: netip.MustParseAddr("10.0.0.1"), IPv6: netip.MustParseAddr("fd00::1"), Tunnel: netip.MustParseAddr("10.77.0.1")}}}
	}
	for typ, count := range map[byte]byte{1: 2, 28: 1, 15: 0} {
		q[len(q)-3] = typ
		r := LocalDNS(q, d)
		if !Answer(q, r) || r[7] != count || r[3] != 0 {
			t.Fatal(typ, r)
		}
	}
	edns := append(bytes.Clone(q), 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0)
	edns[11] = 1
	if r := LocalDNS(edns, d); !Answer(edns, r) || r[10] != 0 || r[11] != 0 {
		t.Fatal("неверный счётчик EDNS")
	}
	q[13] = 'X'
	if r := LocalDNS(q, d); r == nil || r[3] != 3 {
		t.Fatal("утечка неизвестного имени")
	}
	q[20] = 'a'
	if LocalDNS(q, d) != nil {
		t.Fatal("чужая зона")
	}
}
