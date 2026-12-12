package provider

import (
	"crypto/ed25519"
	"reflect"
	"testing"
)

func FuzzChainRoundTrip(f *testing.F) {
	root := ed25519.NewKeyFromSeed(make([]byte, 32))
	for _, c := range []Cert{
		{Role: Device, Rights: Tun, Key: [32]byte{1}, Start: 1, End: 4},
		{Role: Hub, Name: "aa.example.xst", Rights: Link, Key: [32]byte{2}, Start: 2, End: 5},
	} {
		raw, _ := c.Sign(root)
		f.Add(raw)
		parent, _ := (Cert{Role: Intermediate, Key: [32]byte(root[32:]), Name: "example", Rights: 31, Start: 1, End: 10}).Sign(root)
		f.Add(append(parent, raw...))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		parsed, e := ParseChain(b)
		if e != nil {
			return
		}
		var rebuilt []byte
		for _, c := range parsed {
			p, e := c.Sign(root)
			if e != nil {
				t.Fatal(e)
			}
			rebuilt = append(rebuilt, p...)
		}
		again, e := ParseChain(rebuilt)
		if e != nil || len(b) != len(rebuilt) || !reflect.DeepEqual(parsed, again) {
			t.Fatal("изменились поля цепочки")
		}
	})
}

func FuzzRevocationList(f *testing.F) {
	root := ed25519.NewKeyFromSeed(make([]byte, 32))
	ca := ed25519.NewKeyFromSeed(append([]byte{1}, make([]byte, 31)...))
	parent, _ := (Cert{Role: Intermediate, Key: [32]byte(ca[32:]), Name: "example", Rights: 31, Start: 10, End: 1000}).Sign(root)
	t := Trust{Root: [32]byte(root[32:])}
	f.Add([]byte{1, 2, 3}, uint16(35))
	f.Add([]byte{}, uint16(900))
	f.Fuzz(func(test *testing.T, keys []byte, clock uint16) {
		now := uint64(clock%200) + 20
		r := Revocations{Stamp: 20, Revision: 3}
		for i, key := range keys[:min(len(keys), 512)] {
			r.Entries = append(r.Entries, Revocation{[32]byte{1, key, byte(i), byte(i >> 8)}, uint64(key) + 21})
		}
		b, e := r.Sign(ca, parent)
		if e != nil {
			test.Fatal(e)
		}
		checked, e := t.VerifyRevocations(b, "example", now)
		if e != nil {
			test.Fatal(e)
		}
		fresh := checked.Apply(t, now)
		for _, v := range r.Entries {
			if fresh.IsRevoked(v.Key) != (v.Until > now) {
				test.Fatal(v)
			}
		}
	})
}
