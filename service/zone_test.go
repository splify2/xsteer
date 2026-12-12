package service

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/splify2/xsteer/xlink"
)

func TestZone(t *testing.T) {
	d := xlink.Directory{End: uint64(time.Now().Unix()) + 30, Nodes: []xlink.Node{{
		Name: "aa.test.xst", Addr: netip.MustParseAddrPort("192.0.2.1:8443"), IPv6: netip.MustParseAddr("fd00::7"), Tunnel: netip.MustParseAddr("10.77.0.1"),
	}}}
	directory := func() xlink.Directory { return d }
	q := []byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x02AA\x04test\x03XST\x00\x00\x01\x00\x01")
	for typ, count := range map[byte]byte{1: 2, 28: 1, 15: 0} {
		q[len(q)-3] = typ
		r := ZoneAnswer(q, directory)
		if !Answer(q, r) || r[7] != count || r[3] != 0 || r[2]&4 == 0 {
			t.Fatal(typ)
		}
		if count != 0 && binary.BigEndian.Uint32(r[len(q)+6:]) > 30 {
			t.Fatal("слишком большой TTL")
		}
	}
	q[13] = 'b'
	if r := ZoneAnswer(q, directory); !Answer(q, r) || r[3] != 3 {
		t.Fatal("неизвестное имя")
	}
	q[13] = 'a'
	d.End = 0
	if r := ZoneAnswer(q, directory); !Answer(q, r) || r[3] != 3 {
		t.Fatal("устаревший каталог")
	}
	q[len(q)-6] = 'z'
	if ZoneAnswer(q, directory) != nil {
		t.Fatal("внешнее имя")
	}
}
