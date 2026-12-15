package conf

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"time"

	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
)

// Credentials не содержат закрытого ключа. Приложение может сохранить их
// вместе с прежними локальными настройками после повторной проверки.
type Credentials struct {
	Cross, Chain, Nodes []byte
}

func (c *Conf) WithCredentials(u Credentials, priv [32]byte) (*Conf, error) {
	if len(c.Peers) != 1 || len(c.SignedNodes) < 20 || len(u.Nodes) < 20 || binary.BigEndian.Uint64(u.Nodes[4:]) < binary.BigEndian.Uint64(c.SignedNodes[4:]) {
		return nil, provider.ErrCert
	}
	p := c.Peers[0]
	_, domain, ok := provider.SplitName(p.Name)
	if !ok {
		return nil, provider.ErrCert
	}
	now := uint64(time.Now().Unix())
	next := *c
	t := &next.Trust
	if len(u.Cross) > 0 {
		proof, e := provider.ParseChain(u.Cross)
		if e != nil || len(proof) != 1 || proof[0].Role != provider.Cross || proof[0].Name != domain || proof[0].Rights != 31 || proof[0].Start > now || now >= proof[0].End || proof[0].End-proof[0].Start > uint64(provider.Overlap/time.Second) {
			return nil, provider.ErrCert
		}
		if proof[0].Key != t.Root {
			cross, e := t.Transition(u.Cross, domain, now)
			if e != nil {
				return nil, e
			}
			t.Previous, t.PreviousUntil = t.Root, cross.End
			t.Root = cross.Key
		}
	}
	d, e := xlink.Verify(u.Nodes, *t, now)
	n, ok := d.Find(p.Pub)
	if e != nil || !ok || n.Name != p.Name || d.CAHash != sha256.Sum256(c.TLSCA) || len(d.SNI) == 0 {
		return nil, provider.ErrCert
	}
	prior, e := xlink.Verify(c.SignedNodes, c.Trust, binary.BigEndian.Uint64(c.SignedNodes[4:]))
	if e != nil || prior.Pool != d.Pool || prior.Serial > d.Serial || prior.Serial == d.Serial && d.Serial != 0 && !bytes.Equal(c.SignedNodes, u.Nodes) {
		return nil, provider.ErrCert
	}
	names := d.WorkingNames(t.Root)
	if !slices.Contains(names, c.SNI) || c.SNI == prior.WorkingNames(c.Trust.Root)[0] {
		next.SNI, next.TLSName = names[0], names[0]
	}
	t.Chain, t.Names = u.Chain, d.Names()
	// Previous предназначен для удалённых пиров на время перехода.
	// Сохранённая цепочка должна проверяться и после перезапуска.
	pinned := *t
	pinned.PreviousUntil = 0
	me, e := pinned.Local(priv, false, provider.Tun, now)
	if e != nil {
		return nil, e
	}
	old, e := provider.ParseChain(c.Trust.Chain)
	if e != nil {
		return nil, e
	}
	leaf := old[len(old)-1]
	if me.Role != leaf.Role || me.Rights != leaf.Rights || t.Root == c.Trust.Root && me.End < leaf.End {
		return nil, provider.ErrCert
	}
	next.Peers = slices.Clone(c.Peers)
	next.Peers[0].Endpoint = n.Addr.Addr().String()
	next.Peers[0].EndpointPort = int(n.Addr.Port())
	next.SignedNodes = u.Nodes
	return &next, nil
}
func (s *TrustStore) Publish(t provider.Trust) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t.Revoked = s.trust.Revoked
	changed := t.Root != s.trust.Root || !bytes.Equal(t.Chain, s.trust.Chain)
	for k := range t.Blocked {
		if !s.trust.IsRevoked(k) {
			changed = true
			break
		}
	}
	s.trust = t
	if changed {
		s.cancel()
		s.ctx, s.cancel = context.WithCancel(context.Background())
	}
}
