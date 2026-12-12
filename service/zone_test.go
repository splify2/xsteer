package service

import (
	"github.com/splify2/xsteer/xlink"
	"testing"
)

func TestZone(t *testing.T) {
	q := []byte{0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 2, 'A', 'a', 3, 'n', 'e', 't', 3, 'X', 's', 'T', 0, 0, 1, 0, 1}
	load := func() xlink.Directory {
		return xlink.Directory{End: 1 << 40, Nodes: []xlink.Node{{Name: "aa.net.xst", IPv4: [4]byte{10, 0, 0, 1}, IPv6: [16]byte{0xfd}, Tunnel: [4]byte{10, 77, 0, 1}}}}
	}
	if b := zoneAnswer(q, load); !Answer(q, b) || b[7] != 2 || len(b) != len(q)+32 {
		t.Fatal(b)
	}
	q[len(q)-3] = 28
	if b := zoneAnswer(q, load); !Answer(q, b) || b[7] != 1 || len(b) != len(q)+28 {
		t.Fatal(b)
	}
	q[13] = 'b'
	if b := zoneAnswer(q, load); !Answer(q, b) || b[3] != 3 {
		t.Fatal(b)
	}
	if b := zoneAnswer(q, nil); b == nil {
		t.Fatal("утечка")
	}
	q[23] = 'g'
	if zoneAnswer(q, load) != nil {
		t.Fatal("чужая зона")
	}
}
