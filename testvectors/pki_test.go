package testvectors

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"
	"testing"

	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
)

const at = 946684800

func TestPKIVectors(t *testing.T) {
	check := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	public := func(b byte) [32]byte {
		k, e := ecdh.X25519().NewPrivateKey(append([]byte{b}, make([]byte, 31)...))
		check(e)
		return [32]byte(k.PublicKey().Bytes())
	}
	root := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	issuer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	cert := func(sk ed25519.PrivateKey, role byte, name string, key [32]byte) []byte {
		b, e := (provider.Cert{Role: role, Name: name, Key: key, Start: at - 100, End: at + 86400, Rights: provider.Tun | provider.Link}).Sign(sk)
		check(e)
		// Фиксированный серийный номер только для общедоступного тестового набора.
		copy(b[24:32], bytes.Repeat([]byte{role}, 8))
		p := b[:len(b)-64]
		return append(p, ed25519.Sign(sk, p)...)
	}
	ca := cert(root, provider.Intermediate, "example", [32]byte(issuer[32:]))
	hub, dev := public(42), public(11)
	chain := func(c []byte) []byte { return append(bytes.Clone(ca), c...) }
	h := chain(cert(issuer, provider.Hub, "aa.example.xst", hub))
	c := chain(cert(issuer, provider.Device, "", dev))
	dir := xlink.Directory{Start: at - 100, End: at + 3600, Serial: 7, Main: hub, CAHash: [32]byte{3},
		Pool: netip.MustParsePrefix("10.77.0.0/16"), SNI: []string{"example.org"},
		Nodes: []xlink.Node{{Key: hub, Name: "aa.example.xst", Modes: 3, Addr: netip.MustParseAddrPort("192.0.2.1:443"), DisplayName: "Alpha", Country: "DE"}}}
	raw, e := dir.Sign(root)
	check(e)
	revoked, e := (provider.Revocations{Stamp: at, Revision: 8, Entries: []provider.Revocation{{Key: dev, Until: at + 30}}}).Sign(issuer, ca)
	check(e)
	tr := provider.Trust{Root: [32]byte(root[32:])}
	_, e = tr.Verify(h, hub, true, provider.Tun, at)
	check(e)
	_, e = tr.Verify(c, dev, false, provider.Tun, at)
	check(e)
	_, e = xlink.Verify(raw, tr, at)
	check(e)
	r, e := tr.VerifyRevocations(revoked, "example", at)
	check(e)
	if _, e = r.Apply(tr, at).Verify(c, dev, false, provider.Tun, at); e == nil {
		t.Fatal("не применён отзыв")
	}
	for _, b := range [][]byte{h, raw, revoked} {
		bad := bytes.Clone(b)
		bad[len(b)-1] ^= 1
		switch string(b[:4]) {
		case "XSC3":
			_, e = tr.Verify(bad, hub, true, provider.Tun, at)
		case "XSN5":
			_, e = xlink.Verify(bad, tr, at)
		case "XSR2":
			_, e = tr.VerifyRevocations(bad, "example", at)
		default:
			t.Fatal("версия")
		}
		if e == nil {
			t.Fatal("принята подмена")
		}
	}
	values := map[string]string{}
	for name, b := range map[string][]byte{"root": root[32:], "issuer_xsc3": ca, "hub_chain": h, "device_chain": c, "xsn5": raw, "xsr2": revoked} {
		values[name] = hex.EncodeToString(b)
	}
	expected, e := json.MarshalIndent(values, "", "  ")
	check(e)
	expected = append(expected, '\n')
	if os.Getenv("XS_UPDATE_VECTORS") == "1" {
		check(os.WriteFile("pki.json", expected, 0644))
	}
	data, e := os.ReadFile("pki.json")
	check(e)
	if !bytes.Equal(data, expected) {
		t.Fatal("изменились векторы PKI")
	}
}
