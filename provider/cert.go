// Package provider проверяет цепочки XSC2. Закрепление корня передаётся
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
	Size = 128
)
const (
	Tun uint16 = 1 << iota
	Link
	Down
	DNS
	Lossless
)

type Trust struct {
	Root    [32]byte
	Chain   []byte
	Revoked [][32]byte
}
type Cert struct {
	Role       byte
	Rights     uint16
	Start, End uint64
	Key        [32]byte
}

var ErrCert = errors.New("XSC2 — неверная подпись, роль, права, срок или отзыв")
var be = binary.BigEndian

func (c Cert) Sign(k ed25519.PrivateKey) ([]byte, error) {
	if len(k) != ed25519.PrivateKeySize || c.Role < Device || c.Role > Cross || c.Start >= c.End || c.Rights == 0 || c.Key == [32]byte{} {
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

func (t Trust) Verify(chain []byte, key [32]byte, hub bool, need uint16, now uint64) (Cert, error) {
	var zero Cert
	if len(chain) == 0 || len(chain)%Size != 0 || len(chain) > 3*Size || t.Root == [32]byte{} || slices.Contains(t.Revoked, t.Root) {
		return zero, ErrCert
	}
	parent := Cert{Key: t.Root, End: ^uint64(0), Rights: 0xffff}
	for len(chain) > 0 {
		b := chain[:Size]
		chain = chain[Size:]
		c := Cert{b[4], be.Uint16(b[6:]), be.Uint64(b[8:]), be.Uint64(b[16:]), [32]byte(b[32:64])}
		if string(b[:4]) != "XSC2" || b[5] != 0 || c.Key == [32]byte{} || slices.Contains(t.Revoked, c.Key) ||
			c.Start < parent.Start || c.End > parent.End || now < c.Start || now >= c.End ||
			c.Rights == 0 || c.Rights & ^parent.Rights != 0 || c.Rights&need != need ||
			!ed25519.Verify(parent.Key[:], b[:64], b[64:]) {
			return zero, ErrCert
		}
		if len(chain) == 0 {
			if key != c.Key || (hub && c.Role != Hub) || (!hub && c.Role != Device && c.Role != Admin) {
				return zero, ErrCert
			}
			return c, nil
		}
		if !(c.Role == Cross && parent.Role == 0 || c.Role == Intermediate && len(chain) == Size) {
			return zero, ErrCert
		}
		parent = c
	}
	return zero, ErrCert
}

// Issue проверяет делегирование перед подписью. Ключ корня хранится
// отдельно, поэтому первую подпись проверяет получатель с закреплённым
// корнем. Для выдачи сверяем открытый ключ последнего издателя.
func (c Cert) Issue(k ed25519.PrivateKey, prefix []byte) ([]byte, error) {
	if len(k) != ed25519.PrivateKeySize || len(prefix)%Size != 0 || len(prefix) > 2*Size {
		return nil, ErrCert
	}
	if c.Role == Cross && len(prefix) > 0 || c.Role == Intermediate && len(prefix) > Size {
		return nil, ErrCert
	}
	child := c
	for end := len(prefix); end > 0; end -= Size {
		b := prefix[end-Size : end]
		parent := Cert{b[4], be.Uint16(b[6:]), be.Uint64(b[8:]), be.Uint64(b[16:]), [32]byte(b[32:64])}
		if string(b[:4]) != "XSC2" || b[5] != 0 || parent.Key == [32]byte{} ||
			!(parent.Role == Cross && end == Size || parent.Role == Intermediate && child.Role <= Admin) ||
			child.Start < parent.Start || child.End > parent.End || child.Rights & ^parent.Rights != 0 {
			return nil, ErrCert
		}
		if end == len(prefix) {
			if parent.Key != [32]byte(k[32:]) {
				return nil, ErrCert
			}
		} else if !ed25519.Verify(parent.Key[:], prefix[end:end+64], prefix[end+64:end+Size]) {
			return nil, ErrCert
		}
		child = parent
	}
	leaf, e := c.Sign(k)
	if e != nil {
		return nil, e
	}
	return append(slices.Clone(prefix), leaf...), nil
}
