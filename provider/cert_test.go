package provider

import (
	"crypto/ed25519"
	"testing"
)

func TestTrust(t *testing.T) {
	a, ak, _ := ed25519.GenerateKey(nil)
	b, bk, _ := ed25519.GenerateKey(nil)
	i, ik, _ := ed25519.GenerateKey(nil)
	k := [32]byte{42}
	ca := Trust{Root: [32]byte(a)}
	sign := func(role byte, key [32]byte, sk ed25519.PrivateKey) []byte {
		x, e := (Cert{Role: role, Rights: 3, Start: 10, End: 20, Key: key}).Sign(sk)
		if e != nil {
			t.Fatal(e)
		}
		return x
	}
	leaf := sign(Device, k, ik)
	mid := sign(Intermediate, [32]byte(i), bk)
	rotated := append(sign(Cross, [32]byte(b), ak), mid...)
	chain := append(rotated, leaf...)
	check := func(c Trust, x []byte, now uint64, hub bool, mask uint16, want bool) {
		t.Helper()
		if _, e := c.Verify(x, k, hub, mask, now); (e == nil) != want {
			t.Fatalf("допуск %v, ошибка %v", want, e)
		}
	}
	check(ca, chain, 10, false, Tun, true)
	check(Trust{Root: [32]byte(b)}, chain[Size:], 19, false, Tun, true)
	check(ca, chain[Size:], 10, false, Tun, false)
	check(ca, chain, 10, true, Tun, false)
	check(ca, chain, 10, false, Down, false)
	check(ca, chain, 9, false, Tun, false)
	check(ca, chain, 20, false, Tun, false)
	for _, key := range [][32]byte{k, [32]byte(i), [32]byte(b), ca.Root} {
		check(Trust{Root: ca.Root, Revoked: [][32]byte{key}}, chain, 10, false, Tun, false)
	}
	for j := range chain {
		chain[j] ^= 1
		check(ca, chain, 10, false, Tun, false)
		chain[j] ^= 1
	}
}
func FuzzChain(f *testing.F) {
	f.Add(make([]byte, 128))
	f.Fuzz(func(t *testing.T, b []byte) { (Trust{Root: [32]byte{1}}).Verify(b, [32]byte{2}, false, Tun, 10) })
}

func FuzzIssue(f *testing.F) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	prefix, _ := (Cert{Role: Intermediate, Rights: Tun, Start: 1, End: 8, Key: [32]byte(pub)}).Sign(priv)
	f.Add(prefix)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		x := Cert{Role: Device, Rights: Tun, Start: 2, End: 7, Key: [32]byte{3}}
		chain, e := x.Issue(priv, b)
		if e == nil && (len(chain) != len(b)+Size || len(chain) > MaxChain || !ed25519.Verify(pub, chain[len(b):len(b)+64], chain[len(b)+64:])) {
			t.Fatal("неверный результат выпуска")
		}
	})
}

func TestNames(t *testing.T) {
	root, sk, _ := ed25519.GenerateKey(nil)
	mid, mk, _ := ed25519.GenerateKey(nil)
	p := Cert{Role: Intermediate, Start: 1, End: 10, Rights: 31, Name: "sub.domain.xst", Key: [32]byte(mid)}
	prefix, e := p.Sign(sk)
	if e != nil {
		t.Fatal(e)
	}
	c := Cert{Role: Hub, Start: 1, End: 10, Rights: Tun, Key: [32]byte{1}, Name: "aa.sub.domain.xst"}
	chain, e := c.Issue(mk, prefix)
	tr := Trust{Root: [32]byte(root), Names: map[[32]byte]string{c.Key: c.Name}, NamesUntil: 9}
	got, err := tr.Verify(chain, c.Key, true, Tun, 5)
	if e != nil || err != nil || got != c || tr.CheckHub(got, 5) != nil {
		t.Fatal(e, err, got)
	}
	tr.Names[c.Key] = "bb.sub.domain.xst"
	if tr.CheckHub(got, 5) == nil {
		t.Fatal("подмена имени")
	}
	chain[len(prefix)+64] ^= 1
	if _, e = tr.Verify(chain, c.Key, true, Tun, 5); e == nil {
		t.Fatal("подмена подписи")
	}
	for _, bad := range []string{"", "a.domain.xst", "a.badsub.domain.xst", "-a.sub.domain.xst", "a-.sub.domain.xst", "A.sub.domain.xst", "a..sub.domain.xst", "*.sub.domain.xst"} {
		c.Name = bad
		if _, e = c.Issue(mk, prefix); e == nil {
			t.Fatal(bad)
		}
		leaf, _ := c.Sign(mk)
		if _, e = tr.Verify(append(prefix, leaf...), c.Key, true, Tun, 5); e == nil {
			t.Fatal(bad)
		}
	}
}
