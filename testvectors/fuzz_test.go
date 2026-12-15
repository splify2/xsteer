package testvectors

import (
	"bytes"
	"crypto/ed25519"
	"net/netip"
	"testing"

	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
)

func FuzzDirectory(f *testing.F) {
	sk := ed25519.NewKeyFromSeed(make([]byte, 32))
	trust := provider.Trust{Root: [32]byte(sk[32:])}
	for _, name := range []string{"", "aa.example.xst"} {
		d := xlink.Directory{Start: 5, End: 100, Nodes: []xlink.Node{{Key: [32]byte{1}, Name: name, Modes: 3, Addr: netip.MustParseAddrPort("192.0.2.1:443")}}}
		b, _ := d.Sign(sk)
		f.Add(b[:len(b)-64])
		if name != "" {
			d.Pool = netip.MustParsePrefix("10.77.0.0/16")
			d.SNI = []string{"example.org"}
			d.CAHash = [32]byte{1}
			b, _ = d.Sign(sk)
			f.Add(b[:len(b)-64])
			d.Serial, d.Main = 1, d.Nodes[0].Key
			b, _ = d.Sign(sk)
			f.Add(b[:len(b)-64])
		}
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > xlink.DirectoryMax-64 {
			return
		}
		b := append(bytes.Clone(body), ed25519.Sign(sk, body)...)
		d, e := xlink.Verify(b, trust, 10)
		if e != nil {
			return
		}
		rebuilt, e := d.Sign(sk)
		// XSN4 позволяет прочесть старые имена, но выпускать их уже нельзя.
		if b[3] == '4' && !xlink.ValidSNI(d.SNI) {
			if e == nil || !xlink.ValidSNI(d.WorkingNames(trust.Root)) {
				t.Fatal("нарушена политика перехода XSN4")
			}
			return
		}
		if e != nil || !bytes.Equal(b, rebuilt) {
			t.Fatal("нарушена каноническая запись")
		}
	})
}
