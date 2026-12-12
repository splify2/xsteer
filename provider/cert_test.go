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
		x, e := (Cert{role, 3, 10, 20, key}).Sign(sk)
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
