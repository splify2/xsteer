package node

import "github.com/splify2/xsteer/provider"

const (
	MaxDevices = 65536
	MaxTokens  = 16384
	MaxAudit   = 100000
)

type indices struct {
	members, tokens, deviceIDs map[string]int
	devices                    map[Key]int
	revoked                    []Key
}

func (s *Network) reindex() bool {
	if len(s.Devices) > MaxDevices || len(s.Tokens) > MaxTokens || len(s.Audit) > MaxAudit || s.AuditHead < 0 || s.AuditHead >= MaxAudit || len(s.Audit) < MaxAudit && s.AuditHead != 0 {
		return false
	}
	x := &indices{members: make(map[string]int, len(s.Members)), tokens: make(map[string]int, len(s.Tokens)), devices: make(map[Key]int, len(s.Devices)), deviceIDs: make(map[string]int, len(s.Devices))}
	for i, m := range s.Members {
		x.members[m.ID] = i
	}
	for i, t := range s.Tokens {
		x.tokens[t.ID] = i
	}
	for i, d := range s.Devices {
		if d.Slot != i || d.ID != id(d.Key) {
			return false
		}
		x.devices[d.Key] = i
		x.deviceIDs[d.ID] = i
		t, ok := x.tokens[d.Token]
		if d.Revoked || !ok || s.Tokens[t].Revoked {
			x.revoked = append(x.revoked, d.Key)
		}
	}
	if len(x.devices) != len(s.Devices) || len(x.deviceIDs) != len(s.Devices) || len(x.members) != len(s.Members) || len(x.tokens) != len(s.Tokens) {
		return false
	}
	s.index = x
	return true
}
func (s *Network) indices() *indices {
	if s.index == nil && !s.reindex() {
		return &indices{}
	}
	return s.index
}
func (s *Network) member(id string) *Member {
	if i, ok := s.indices().members[id]; ok {
		return &s.Members[i]
	}
	return nil
}
func (s *Network) token(id string) *Token {
	if i, ok := s.indices().tokens[id]; ok {
		return &s.Tokens[i]
	}
	return nil
}
func (s *Network) device(key Key) *Device {
	if i, ok := s.indices().devices[key]; ok {
		return &s.Devices[i]
	}
	return nil
}
func (s *Network) freeLabel(label string) bool {
	name := label + "." + s.Domain + ".xst"
	if !provider.Label(label) || len(name) > 253 {
		return false
	}
	for _, m := range s.Members {
		if m.Name == name {
			return false
		}
	}
	for _, t := range s.Tokens {
		if t.Role == "join" && !t.Revoked && t.Used == 0 && t.Until > now() && t.NodeLabel == label {
			return false
		}
	}
	return true
}
func (s *Network) availableLabel() string {
	for i := range 26 * 26 {
		label := string([]byte{byte('a' + i/26), byte('a' + i%26)})
		if s.freeLabel(label) {
			return label
		}
	}
	return ""
}
