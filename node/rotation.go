package node

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"time"

	"github.com/splify2/xsteer/provider"
)

const rotateNetwork = 45

func (s *Network) cross() []byte {
	if len(s.Cross) >= provider.Size && uint64(now()) < be.Uint64(s.Cross[16:]) {
		return s.Cross
	}
	return nil
}
func (s *Network) acceptRoot(next *Network) bool {
	if s.Root == next.Root {
		return s.Previous == next.Previous && string(s.Cross) == string(next.Cross)
	}
	proof, e := (provider.Trust{Root: s.Root}).Transition(next.Cross, s.Domain, uint64(now()))
	return e == nil && next.Previous == s.Root && proof.Key == next.Root
}

// Сначала на диске появляются ключ TLS и кандидат. До сохранения нового
// снимка root.key остаётся рабочим. После сбоя выбираем ключ по открытому.
func (n *Node) promoteKey() {
	if n.data.Network.Main != n.id {
		return
	}
	b, e := os.ReadFile(n.path("root.next"))
	defer clear(b)
	if e == nil && len(b) == 32 && verifyKey(Key(b)) == n.data.Network.Root {
		_ = os.Rename(n.path("root.next"), n.path("root.key"))
	}
}
func (n *Node) tlsSigner() ed25519.PrivateKey {
	b, e := os.ReadFile(n.path("tls-ca.key"))
	defer clear(b)
	if e == nil && len(b) == 32 {
		return signing(Key(b))
	}
	return nil
}

type rotation struct {
	Root                  Key
	RootUntil             uint64
	Cross, Signed, Roster []byte
	Parents, Bridges      [][]byte
}

func (n *Node) stage(s Network) (rotation, error) {
	var r rotation
	if n.id != s.Main || s.cross() != nil {
		return r, denied
	}
	old, e := n.root()
	if e != nil {
		return r, e
	}
	if n.tlsSigner() == nil {
		if s.Previous != (Key{}) {
			return r, denied
		}
		key, e := tunnelIssuer(old)
		if e != nil {
			return r, e
		}
		defer clear(key)
		if e = write(n.path("tls-ca.key"), key.Seed()); e != nil {
			return r, e
		}
	}
	n.promoteKey()
	next := random()
	at := time.Now()
	s = s.clone()
	s.Root = verifyKey(next)
	start, end := uint64(at.Unix()), uint64(at.Add(provider.Overlap).Unix())
	if s.RootUntil != 0 && end > s.RootUntil {
		return r, denied
	}
	cross, e := (provider.Cert{Name: s.Domain, Key: s.Root, Role: provider.Cross, Rights: 31, Start: start, End: end}).Sign(signing(old))
	if e != nil {
		return r, e
	}
	s.RootUntil = provider.RootEnd(at)
	for i := range s.Members {
		m := &s.Members[i]
		if e = s.provision(next, m); e != nil {
			return r, e
		}
		bridge, e := (provider.Cert{Name: s.Domain, Key: m.Issuer, Role: provider.Intermediate, Rights: 31, Start: start, End: end}).Sign(signing(next))
		if e != nil {
			return r, e
		}
		r.Parents = append(r.Parents, m.Parent)
		r.Bridges = append(r.Bridges, bridge)
	}
	if e = s.sign(next); e != nil {
		return r, e
	}
	r.Root, r.RootUntil, r.Cross, r.Signed, r.Roster = s.Root, s.RootUntil, cross, s.Signed, s.Roster
	return r, write(n.path("root.next"), next[:])
}
func (n *Node) rotateRoot(s *Network) error {
	if s.cross() != nil {
		return denied
	}
	var r rotation
	var e error
	if n.id == s.Main {
		r, e = n.stage(*s)
	} else {
		var raw []byte
		raw, e = meshRPC(*s.member(s.Main), s.TLSCA, n.data.Private, n.trust(s), rotateNetwork, be.AppendUint64(nil, s.Revision))
		if e == nil {
			e = json.Unmarshal(raw, &r)
		}
	}
	if e != nil || len(r.Parents) != len(s.Members) || len(r.Bridges) != len(s.Members) {
		return denied
	}
	old := *s
	s.Serial++
	s.Previous, s.Root, s.RootUntil, s.Cross, s.Signed, s.Roster = s.Root, r.Root, r.RootUntil, r.Cross, r.Signed, r.Roster
	for i := range s.Members {
		s.Members[i].Parent = r.Parents[i]
		s.Members[i].Bridge = r.Bridges[i]
	}
	if !old.acceptRoot(s) || s.validate() != nil {
		return denied
	}
	return n.renewDevices(s, true)
}
func (s *Network) checkBridge(m Member) bool {
	if s.cross() == nil {
		return true
	}
	now := uint64(now())
	c, e := (provider.Trust{Root: s.Previous}).Transition(s.Cross, s.Domain, now)
	if e != nil || c.Key != s.Root {
		return false
	}
	a, e := (provider.Trust{Root: s.Root}).VerifyIssuer(m.Bridge, now)
	return e == nil && a.Name == s.Domain && a.Key == m.Issuer && a.Start >= c.Start && a.End <= c.End && a.Rights == 31
}
