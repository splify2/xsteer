package provider

import (
	"crypto/ed25519"
	"slices"
)

const MaxRevocations = 65536

type Revocation struct {
	Key   [32]byte
	Until uint64
}
type Revocations struct {
	Stamp, Revision uint64
	Entries         []Revocation
}

func (r Revocations) Sign(k ed25519.PrivateKey, parent []byte) ([]byte, error) {
	if len(r.Entries) > MaxRevocations || len(k) != ed25519.PrivateKeySize || len(parent) > Size+247 || len(parent) < Size {
		return nil, ErrCert
	}
	b := be.AppendUint64([]byte("XSR2"), r.Stamp)
	b = be.AppendUint64(b, r.Revision)
	b = be.AppendUint16(b, uint16(len(parent)))
	b = append(b, parent...)
	for _, v := range r.Entries {
		if v.Until <= r.Stamp || v.Key == [32]byte{} {
			return nil, ErrCert
		}
		b = append(b, v.Key[:]...)
		b = be.AppendUint64(b, v.Until)
	}
	return append(b, ed25519.Sign(k, b)...), nil
}
func (t Trust) VerifyRevocations(b []byte, domain string, now uint64) (Revocations, error) {
	var r Revocations
	if len(b) < 22+Size+64 || string(b[:4]) != "XSR2" || t.Root == [32]byte{} || t.IsRevoked(t.Root) {
		return r, ErrCert
	}
	n := int(be.Uint16(b[20:]))
	p := len(b) - 64
	if p < 22+n || (p-22-n)%40 != 0 || (p-22-n)/40 > MaxRevocations {
		return r, ErrCert
	}
	stamp := be.Uint64(b[4:])
	ca, err := t.VerifyIssuer(b[22:22+n], now)
	if err != nil || ca.Name != domain || ca.Rights&Link == 0 || stamp < ca.Start || stamp >= ca.End || t.IsRevoked(ca.Key) || stamp > now+300 || stamp+300 < now || !ed25519.Verify(ca.Key[:], b[:p], b[p:]) {
		return r, ErrCert
	}
	r.Stamp, r.Revision = stamp, be.Uint64(b[12:])
	for data := b[22+n : p]; len(data) > 0; data = data[40:] {
		v := Revocation{[32]byte(data), be.Uint64(data[32:])}
		if v.Key == [32]byte{} || v.Until <= stamp {
			return Revocations{}, ErrCert
		}
		if v.Until > now {
			r.Entries = append(r.Entries, v)
		}
	}
	return r, nil
}

// Отдельные местные запреты не снимаются обновлением сети.
func (r Revocations) Apply(t Trust, now uint64) Trust {
	blocked := make(map[[32]byte]bool, len(r.Entries))
	for _, v := range r.Entries {
		if v.Until > now {
			blocked[v.Key] = true
		}
	}
	t.Blocked = blocked
	t.Revoked = slices.Clone(t.Revoked)
	return t
}
