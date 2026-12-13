package xlink

import (
	"bytes"
	"crypto/ed25519"
	"net/netip"
	"testing"

	"github.com/splify2/xsteer/provider"
)

func FuzzSignedDirectory(f *testing.F) {
	sk := ed25519.NewKeyFromSeed(make([]byte, 32))
	trust := provider.Trust{Root: [32]byte(sk[32:])}
	for _, name := range []string{"", "aa.example.xst"} {
		d := Directory{Start: 5, End: 100, Nodes: []Node{{Key: [32]byte{1}, Name: name, Modes: 3, Addr: netip.MustParseAddrPort("192.0.2.1:443")}}}
		b, _ := d.Sign(sk)
		f.Add(b[:len(b)-64])
		if name != "" {
			d.Pool = netip.MustParsePrefix("10.77.0.0/16")
			d.SNI = []string{"example.org"}
			d.CAHash = [32]byte{1}
			b, _ = d.Sign(sk)
			f.Add(b[:len(b)-64])
		}
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > DirectoryMax-64 {
			return
		}
		b := append(bytes.Clone(body), ed25519.Sign(sk, body)...)
		d, e := Verify(b, trust, 10)
		if e != nil {
			return
		}
		rebuilt, e := d.Sign(sk)
		if e != nil || !bytes.Equal(b, rebuilt) {
			t.Fatal("нарушена каноническая запись")
		}
	})
}
func FuzzUpdateParts(f *testing.F) {
	f.Add([]byte("XSU2"), []byte("XSC2"), []byte("XSN4"), []byte("XSR2"))
	f.Add([]byte("XSC2"), []byte("device"), make([]byte, DirectoryMax), []byte("XSR2"))
	f.Fuzz(func(t *testing.T, cross, chain, nodes, revoked []byte) {
		if len(cross) > 375 || len(chain) > provider.MaxChain || len(nodes) > DirectoryMax || len(revoked) == 0 || len(revoked) > 2<<20 {
			return
		}
		b := EncodeUpdate(cross, chain, nodes, revoked)
		a, c, n, r, e := DecodeUpdate(b)
		if e != nil || !bytes.Equal(a, cross) || !bytes.Equal(c, chain) || !bytes.Equal(n, nodes) || !bytes.Equal(r, revoked) {
			t.Fatal("потеря поля")
		}
	})
}
