// Package provider проверяет цепочки XSC2 и XSC3. Закрепление корня передаётся
// отдельно от цепочки, присланной собеседником.
package provider

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"slices"
)

const (
	Device byte = iota + 1
	Hub
	Admin
	Intermediate
	Cross
	Size     = 128
	MaxChain = 3 * (Size + 253)
)
const (
	Tun uint16 = 1 << iota
	Link
	Down
	DNS
	Lossless
)

type Trust struct {
	Previous      [32]byte
	PreviousUntil uint64
	// Blocked принадлежит опубликованному снимку управляемой сети.
	Blocked map[[32]byte]bool
	Names   map[[32]byte]string
	Root    [32]byte
	Chain   []byte
	Revoked [][32]byte
}

func (t Trust) IsRevoked(k [32]byte) bool {
	return t.Blocked[k] || slices.Contains(t.Revoked, k)
}

type Cert struct {
	Name       string
	Role       byte
	Rights     uint16
	Start, End uint64
	Key        [32]byte
}

var ErrCert = errors.New("XSC — неверная подпись, роль, права, срок или отзыв")
var be = binary.BigEndian

func (c Cert) Sign(k ed25519.PrivateKey) ([]byte, error) {
	if len(k) != ed25519.PrivateKeySize || !c.validName() || c.Role < Device || c.Role > Cross || c.Start >= c.End || c.Rights == 0 || c.Key == [32]byte{} {
		return nil, ErrCert
	}
	b := make([]byte, 64, Size)
	copy(b, "XSC2")
	b[4] = c.Role
	be.PutUint16(b[6:], c.Rights)
	be.PutUint64(b[8:], c.Start)
	be.PutUint64(b[16:], c.End)
	rand.Read(b[24:32])
	copy(b[32:], c.Key[:])
	if c.Name != "" {
		b[3] = '3'
		b[5] = byte(len(c.Name))
		b = append(b, c.Name...)
	}
	return append(b, ed25519.Sign(k, b)...), nil
}

// Проверяем своё удостоверение до настройки интерфейсов или запуска слушателя.
func (t Trust) Local(priv [32]byte, hub bool, need uint16, now uint64) (Cert, error) {
	k, e := ecdh.X25519().NewPrivateKey(priv[:])
	if e != nil {
		return Cert{}, e
	}
	return t.Verify(t.Chain, [32]byte(k.PublicKey().Bytes()), hub, need, now)
}

// ParseChain проверяет границы элементов. Подписи проверяются отдельно.
func ParseChain(raw []byte) ([]Cert, error) {
	if len(raw) == 0 || len(raw) > MaxChain {
		return nil, ErrCert
	}
	var out []Cert
	for len(raw) > 0 {
		if len(raw) < Size || len(out) == 3 {
			return nil, ErrCert
		}
		n := int(raw[5])
		if len(raw) < Size+n || !(string(raw[:4]) == "XSC2" && n == 0 || string(raw[:4]) == "XSC3" && n > 0) {
			return nil, ErrCert
		}
		c := Cert{Name: string(raw[64 : 64+n]), Role: raw[4], Rights: be.Uint16(raw[6:]), Start: be.Uint64(raw[8:]), End: be.Uint64(raw[16:]), Key: [32]byte(raw[32:64])}
		if c.Role < Device || c.Role > Cross || !c.validName() || c.Key == [32]byte{} || c.Start >= c.End || c.Rights == 0 {
			return nil, ErrCert
		}
		out = append(out, c)
		raw = raw[Size+n:]
	}
	return out, nil
}
func (c Cert) follows(p Cert) bool {
	return c.Start >= p.Start && c.End <= p.End && c.Rights & ^p.Rights == 0 && c.within(p) &&
		(p.Role == 0 || p.Role == Cross && c.Role != Cross || p.Role == Intermediate && c.Role <= Admin)
}
func (c Cert) signedBy(k [32]byte, b []byte) bool {
	n := 64 + len(c.Name)
	return ed25519.Verify(k[:], b[:n], b[n:n+64])
}

func (t Trust) Verify(chain []byte, key [32]byte, hub bool, need uint16, now uint64) (Cert, error) {
	leaf, err := t.verify(chain, key, hub, need, now)
	if err != nil && now < t.PreviousUntil && t.Previous != [32]byte{} {
		t.Root = t.Previous
		leaf, err = t.verify(chain, key, hub, need, now)
		if err == nil {
			leaf.End = min(leaf.End, t.PreviousUntil)
		}
	}
	return leaf, err
}
func (t Trust) verify(chain []byte, key [32]byte, hub bool, need uint16, now uint64) (Cert, error) {
	certs, e := ParseChain(chain)
	if e != nil || t.Root == [32]byte{} || t.IsRevoked(t.Root) {
		return Cert{}, ErrCert
	}
	// Уже закреплённый новый корень проверяет цепочку от своего ключа.
	if len(certs) > 1 && certs[0].Role == Cross && certs[0].Key == t.Root {
		chain = chain[Size+len(certs[0].Name):]
		certs = certs[1:]
	}
	p := Cert{Key: t.Root, End: ^uint64(0), Rights: 0xffff}
	for _, c := range certs {
		if !c.follows(p) || t.IsRevoked(c.Key) || now < c.Start || now >= c.End || c.Rights&need != need || !c.signedBy(p.Key, chain) {
			return Cert{}, ErrCert
		}
		chain = chain[Size+len(c.Name):]
		p = c
	}
	if p.Key != key || hub && p.Role != Hub || !hub && p.Role != Device && p.Role != Admin {
		return Cert{}, ErrCert
	}
	if hub && t.Names != nil {
		if want, ok := t.Names[key]; !ok || p.Name != want {
			return Cert{}, ErrCert
		}
	}
	return p, nil
}

func (t Trust) VerifyIssuer(b []byte, now uint64) (Cert, error) {
	a, e := ParseChain(b)
	if e != nil || len(a) != 1 || a[0].Role != Intermediate || now < a[0].Start || now >= a[0].End || !a[0].signedBy(t.Root, b) {
		return Cert{}, ErrCert
	}
	return a[0], nil
}

// Первую подпись проверяет получатель с закреплённым корнем.
func (c Cert) Issue(k ed25519.PrivateKey, prefix []byte) ([]byte, error) {
	if len(k) != ed25519.PrivateKeySize {
		return nil, ErrCert
	}
	if len(prefix) > 0 {
		certs, e := ParseChain(prefix)
		if e != nil || len(certs) > 2 {
			return nil, ErrCert
		}
		b := prefix
		var parent Cert
		for i, p := range certs {
			if p.Role != Cross && p.Role != Intermediate || i > 0 && (!p.follows(parent) || !p.signedBy(parent.Key, b)) {
				return nil, ErrCert
			}
			parent = p
			b = b[Size+len(p.Name):]
		}
		if parent.Key != [32]byte(k[32:]) || !c.follows(parent) {
			return nil, ErrCert
		}
	}
	leaf, e := c.Sign(k)
	if e != nil {
		return nil, e
	}
	return append(slices.Clone(prefix), leaf...), nil
}
