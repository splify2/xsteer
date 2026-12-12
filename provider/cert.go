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
	Names           map[[32]byte]string
	NamesUntil      uint64
	Root            [32]byte
	Chain           []byte
	Revoked         [][32]byte
	RevocationIndex map[[32]byte]bool
}
type Cert struct {
	Role       byte
	Rights     uint16
	Start, End uint64
	Key        [32]byte
	Name       string
}

var ErrCert = errors.New("XSC2/XSC3 — неверная подпись, роль, права, срок или отзыв")
var be = binary.BigEndian

func (c Cert) Sign(k ed25519.PrivateKey) ([]byte, error) {
	if !c.validName() || len(k) != ed25519.PrivateKeySize || c.Role < Device || c.Role > Cross || c.Start >= c.End || c.Rights == 0 || c.Key == [32]byte{} {
		return nil, ErrCert
	}
	b := make([]byte, 64, Size)
	copy(b, "XSC2")
	b[4] = c.Role
	if c.Name != "" {
		b[3] = '3'
		b[5] = byte(len(c.Name))
		b = append(b, c.Name...)
	}
	be.PutUint16(b[6:], c.Rights)
	be.PutUint64(b[8:], c.Start)
	be.PutUint64(b[16:], c.End)
	rand.Read(b[24:32])
	copy(b[32:64], c.Key[:])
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

// ParseChain проверяет границы и порядок ролей. Подписи проверяет Verify.
func ParseChain(b []byte) ([]Cert, error) {
	if len(b) == 0 || len(b) > MaxChain {
		return nil, ErrCert
	}
	var out []Cert
	for len(b) > 0 {
		c, rest, e := Decode(b)
		if e != nil || len(out) >= 3 || len(out) > 0 && !out[len(out)-1].delegates(c) {
			return nil, ErrCert
		}
		out = append(out, c)
		b = rest
	}
	return out, nil
}

// Decode делит цепочку на записи. Подпись и полномочия проверяет Verify.
func Decode(b []byte) (Cert, []byte, error) {
	if len(b) < Size || len(b) > MaxChain {
		return Cert{}, nil, ErrCert
	}
	size := Size + int(b[5])
	if size > len(b) || (b[5] == 0 && string(b[:4]) != "XSC2") || (b[5] != 0 && string(b[:4]) != "XSC3") {
		return Cert{}, nil, ErrCert
	}
	c := Cert{b[4], be.Uint16(b[6:]), be.Uint64(b[8:]), be.Uint64(b[16:]), [32]byte(b[32:64]), string(b[64 : size-64])}
	if c.Key == [32]byte{} || !c.validName() || c.Role < Device || c.Role > Cross || c.Start >= c.End || c.Rights == 0 {
		return Cert{}, nil, ErrCert
	}
	return c, b[size:], nil
}
func (c Cert) delegates(child Cert) bool {
	return (c.Role == 0 || c.Role == Cross && child.Role != Cross || c.Role == Intermediate && child.Role <= Admin) &&
		child.Start >= c.Start && child.End <= c.End && child.Rights & ^c.Rights == 0 && c.permits(child)
}

// IsRevoked использует индекс неизменяемого снимка. После добавления
// локальных запретов проверяем также дополненную часть списка.
func (t Trust) IsRevoked(key [32]byte) bool {
	n := len(t.RevocationIndex)
	if n > len(t.Revoked) {
		n = 0
	}
	return t.RevocationIndex[key] || slices.Contains(t.Revoked[n:], key)
}

func (t Trust) Verify(chain []byte, key [32]byte, hub bool, need uint16, now uint64) (Cert, error) {
	if t.Root == [32]byte{} || t.IsRevoked(t.Root) {
		return Cert{}, ErrCert
	}
	parent := Cert{Key: t.Root, End: ^uint64(0), Rights: 0xffff}
	for len(chain) > 0 {
		c, rest, e := Decode(chain)
		end := len(chain) - len(rest)
		if e != nil || !parent.delegates(c) || now < c.Start || now >= c.End || c.Rights&need != need || t.IsRevoked(c.Key) ||
			!ed25519.Verify(parent.Key[:], chain[:end-64], chain[end-64:end]) {
			return Cert{}, ErrCert
		}
		if len(rest) == 0 {
			if key != c.Key || hub && (c.Role != Hub || t.Names != nil && (c.Name == "" || t.Names[key] != c.Name)) || !hub && c.Role != Device && c.Role != Admin {
				return Cert{}, ErrCert
			}
			return c, nil
		}
		parent, chain = c, rest
	}
	return Cert{}, ErrCert
}

func (c Cert) Issue(k ed25519.PrivateKey, prefix []byte) ([]byte, error) {
	if len(k) != ed25519.PrivateKeySize {
		return nil, ErrCert
	}
	parent := Cert{End: ^uint64(0), Rights: 0xffff}
	for b := prefix; len(b) > 0; {
		v, rest, e := Decode(b)
		end := len(b) - len(rest)
		if e != nil || !parent.delegates(v) || parent.Role != 0 && !ed25519.Verify(parent.Key[:], b[:end-64], b[end-64:end]) {
			return nil, ErrCert
		}
		parent, b = v, rest
	}
	if !parent.delegates(c) || parent.Role != 0 && parent.Key != [32]byte(k[32:]) {
		return nil, ErrCert
	}
	leaf, e := c.Sign(k)
	if e != nil {
		return nil, e
	}
	return append(slices.Clone(prefix), leaf...), nil
}
