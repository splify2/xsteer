package bootstrap

import (
	"crypto/ed25519"
	"net/netip"
	"testing"

	"github.com/splify2/xsteer/xlink"
)

func TestFutureDirectory(t *testing.T) {
	pub, sk, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	d := xlink.Directory{Start: 100, End: 200, Nodes: []xlink.Node{{
		Key: [32]byte{1}, Addr: netip.MustParseAddrPort("192.0.2.1:8443"), Modes: 1,
	}}}
	raw, err := d.Sign(sk)
	if err != nil {
		t.Fatal(err)
	}
	for stamp, want := range map[uint64]error{99: ErrClock, 100: nil, 200: ErrAccess} {
		nodes, err := Verify([32]byte(pub), raw, stamp)
		if err != want || (len(nodes) == 1) != (want == nil) {
			t.Fatalf("время %d, ошибка %v, нод %d", stamp, err, len(nodes))
		}
	}
	raw[len(raw)-1] ^= 1
	if _, err := Verify([32]byte(pub), raw, 99); err != ErrAccess {
		t.Fatal("нельзя доверять времени из неподписанного списка", err)
	}
}
