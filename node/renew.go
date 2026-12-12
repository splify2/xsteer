package node

import (
	"bytes"
	"time"

	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
)

func leafEnd(chain []byte) uint64 {
	a, e := provider.ParseChain(chain)
	if e != nil {
		return 0
	}
	return a[len(a)-1].End
}
func (n *Node) renewDevice(s *Network, d *Device, t *Token) error {
	role := byte(provider.Device)
	if t.Role == "admin" {
		role = provider.Admin
	}
	parent := s.member(n.id).Parent
	c := provider.Cert{Role: role, Key: d.Key, Rights: t.Rights, Start: max(uint64(now()-300), be.Uint64(parent[8:])), End: min(uint64(t.Until), uint64(time.Now().Add(provider.DeviceTTL).Unix()), be.Uint64(parent[16:]))}
	var err error
	d.Chain, err = c.Issue(signing(n.data.Issuer), parent)
	return err
}
func (s *Network) renewable(d *Device, deadline uint64) bool {
	if d.Revoked || len(d.Chain) == 0 {
		return false
	}
	t := s.token(d.Token)
	if t == nil || t.Revoked || t.Until <= now() {
		return false
	}
	end := leafEnd(d.Chain)
	return end != 0 && end <= deadline && end < uint64(t.Until) && end < be.Uint64(s.member(s.Manager).Parent[16:])
}
func (n *Node) renewDevices(s *Network, all bool) error {
	deadline := uint64(time.Now().Add(provider.DeviceRenew).Unix())
	for i := range s.Devices {
		d := &s.Devices[i]
		t := s.token(d.Token)
		if !s.renewable(d, deadline) && !(all && len(d.Chain) > 0 && !d.Revoked && t != nil && !t.Revoked && t.Until > now()) {
			continue
		}
		if err := n.renewDevice(s, d, t); err != nil {
			return err
		}
	}
	return nil
}

// Список подписывает действующая управляющая нода своим промежуточным CA.
// Реплики получают те же байты независимо от частоты изменения реестра.
func (n *Node) revocations(s *Network) []byte {
	if n.id != s.Manager {
		return n.crl
	}
	stamp := uint64(now())
	if len(n.crl) >= 22 && be.Uint64(n.crl[12:]) == s.Revision && be.Uint64(n.crl[4:])+60 > stamp && stamp < n.pruneAt {
		return n.crl
	}
	r := provider.Revocations{Stamp: stamp, Revision: s.Revision}
	n.pruneAt = ^uint64(0)
	for k := range s.index.blocked {
		d := s.device(k)
		if d == nil {
			continue
		}
		end := leafEnd(d.Chain)
		if end <= stamp {
			continue
		}
		r.Entries = append(r.Entries, provider.Revocation{Key: k, Until: end})
		n.pruneAt = min(n.pruneAt, end)
	}
	n.crl, _ = r.Sign(signing(n.data.Issuer), s.member(n.id).Parent)
	return n.crl
}
func validList(s *Network, b []byte) bool {
	m := s.member(s.Manager)
	if len(b) < 22 || m == nil || !bytes.HasPrefix(b[22:], m.Parent) {
		return false
	}
	r, e := (provider.Trust{Root: s.Root}).VerifyRevocations(b, s.Domain, uint64(now()))
	return e == nil && r.Revision == s.Revision
}
func (n *Node) update(key Key) []byte {
	n.mu.Lock()
	defer n.mu.Unlock()
	s := &n.data.Network
	d := s.device(key)
	if d == nil || len(d.Chain) == 0 || d.Revoked || !s.allows(s.token(d.Token), n.id) {
		return nil
	}
	crl := n.revocations(s)
	if len(crl) == 0 {
		return nil
	}
	return xlink.EncodeUpdate(s.cross(), d.Chain, s.Signed, crl)
}
