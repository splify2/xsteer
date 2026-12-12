package xlink

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"strings"
	"testing"

	"github.com/splify2/xsteer/provider"
)

func TestSignedNames(t *testing.T) {
	pub, k, _ := ed25519.GenerateKey(rand.Reader)
	trust := provider.Trust{Root: [32]byte(pub)}
	d := Directory{Serial: 5, Main: [32]byte{1}, Start: 1, End: 4, SNI: []string{"ya.hui"}, Pool: netip.MustParsePrefix("10.1.0.0/16"), CAHash: [32]byte{9}}
	n := Node{Key: d.Main, Name: "aa.test.xst", Modes: 3, Addr: netip.MustParseAddrPort("192.0.2.1:42"), DisplayName: strings.Repeat("🌿", 48), Country: "FI"}
	d.Nodes = []Node{n}
	b, e := d.Sign(k)
	if e != nil {
		t.Fatal(e)
	}
	got, e := Verify(b, trust, 2)
	if e != nil || got.Serial != 5 || got.Main != d.Main || got.Nodes[0] != n || Flag("FI") != "🇫🇮" || len(Countries) != 249 {
		t.Fatal(got, e)
	}
	b[len(b)-65] ^= 1
	if _, e = Verify(b, trust, 2); e == nil {
		t.Fatal("подмена страны")
	}
	for _, bad := range []string{"ZZ", "EU", "fi", "ФИ", "XX", "UK"} {
		d.Nodes[0].Country = bad
		if _, e = d.Sign(k); e == nil {
			t.Fatal(bad)
		}
	}
	d.Nodes[0].Country = ""
	for _, bad := range []string{"\n", "\u0081", "\xff", n.DisplayName + "!"} {
		d.Nodes[0].DisplayName = bad
		if _, e = d.Sign(k); e == nil {
			t.Fatal(bad)
		}
	}
}
