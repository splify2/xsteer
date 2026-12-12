package node

import "github.com/splify2/xsteer/provider"

const (
	MaxDevices = 65536
	MaxTokens  = 16384
	MaxAudit   = 100000
)

type indices struct {
	localChain                 []byte // Под блокировкой ноды, только для текущего неизменяемого снимка.
	members, tokens, deviceIDs map[string]int
	devices                    map[Key]int
	revoked                    []Key
	denied                     map[Key]bool
	names                      map[Key]string
	labels                     map[string]int64
}

func (s *Network) reindex() bool {
	if len(s.Devices) > MaxDevices || len(s.Tokens) > MaxTokens || len(s.Audit) > MaxAudit || s.AuditHead < 0 || s.AuditHead >= MaxAudit || len(s.Audit) < MaxAudit && s.AuditHead != 0 {
		return false
	}
	x := &indices{members: make(map[string]int, len(s.Members)), tokens: make(map[string]int, len(s.Tokens)), devices: make(map[Key]int, len(s.Devices)), deviceIDs: make(map[string]int, len(s.Devices))}
	x.denied = make(map[Key]bool)
	x.labels = make(map[string]int64)
	if s.Domain != "" {
		x.names = make(map[Key]string, len(s.Members))
	}
	for i, m := range s.Members {
		if s.Domain != "" {
			label, _, ok := provider.SplitName(m.Name)
			if !ok {
				return false
			}
			x.names[m.Key] = m.Name
			x.labels[label] = 1<<63 - 1
		}
		x.members[m.ID] = i
	}
	for i, t := range s.Tokens {
		x.tokens[t.ID] = i
		if t.Role == "join" && !t.Revoked && t.Used == 0 {
			x.labels[t.NodeLabel] = max(x.labels[t.NodeLabel], t.Until)
		}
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
			x.denied[d.Key] = true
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
	return s.indices().labels[label] <= now()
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
