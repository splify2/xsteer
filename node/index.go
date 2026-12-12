package node

import (
	"fmt"
	"github.com/splify2/xsteer/hub"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
	"slices"
	"strings"
)

const maxTokens = 16384
const maxAudit = 100000

// Индексы принадлежат конкретному опубликованному снимку. При копировании
// номера элементов сохраняются, указатели на срезы хранить здесь нельзя.
type index struct {
	members, tokens, devices map[string]int
	names                    map[Key]string
}

func (s *Network) reindex() error {
	if len(s.Members) > xlink.MaxNodes || len(s.Tokens) > maxTokens || len(s.Devices) > hub.DeviceSlots || len(s.Audit) > maxAudit || s.Cursor < 0 || s.Cursor >= maxAudit || len(s.Audit) < maxAudit && s.Cursor != 0 {
		return denied
	}
	v := index{make(map[string]int, len(s.Members)), make(map[string]int, len(s.Tokens)), make(map[string]int, len(s.Devices)), make(map[Key]string)}
	for i, m := range s.Members {
		if _, ok := v.members[m.ID]; ok {
			return denied
		}
		v.members[m.ID] = i
		v.names[m.Key] = m.Name
	}
	for i, t := range s.Tokens {
		if _, ok := v.tokens[t.ID]; ok || len(t.Nodes) > xlink.MaxNodes {
			return denied
		}
		v.tokens[t.ID] = i
	}
	for i, d := range s.Devices {
		if _, ok := v.devices[d.ID]; ok || d.ID != id(d.Key) || d.Slot != i {
			return denied
		}
		v.devices[d.ID] = i
	}
	s.index = v
	return nil
}
func (s *Network) member(k string) *Member {
	if i, ok := s.index.members[k]; ok {
		return &s.Members[i]
	}
	return nil
}
func (s *Network) token(k string) *Token {
	if i, ok := s.index.tokens[k]; ok {
		return &s.Tokens[i]
	}
	return nil
}
func (s *Network) device(k Key) *Device {
	if i, ok := s.index.devices[id(k)]; ok && s.Devices[i].Key == k {
		return &s.Devices[i]
	}
	return nil
}
func (s Network) clone() Network {
	s.Members = slices.Clone(s.Members)
	s.Devices = slices.Clone(s.Devices)
	s.Tokens = slices.Clone(s.Tokens)
	s.Audit = slices.Clone(s.Audit)
	return s
}
func (s *Network) allocate(label string) (string, error) {
	used := map[string]bool{}
	for _, m := range s.Members {
		used[m.Name] = true
	}
	for _, t := range s.Tokens {
		if t.Role == "join" && !t.Revoked && t.Used == 0 && t.Until > now() {
			used[t.NodeName] = true
		}
	}
	if len(used) >= xlink.MaxNodes {
		return "", denied
	}
	for i := 0; i < 26*26; i++ {
		l := label
		if l == "" {
			l = string([]byte{'a' + byte(i/26), 'a' + byte(i%26)})
		}
		name := l + "." + s.Domain + ".xst"
		if !provider.Label(l) || len(name) > 253 {
			return "", denied
		}
		if !used[name] {
			return name, nil
		}
		if label != "" {
			return "", denied
		}
	}
	return "", denied
}
func (s *Network) checkName(m Member) bool {
	_, d, ok := provider.SplitName(m.Name)
	return ok && d == s.Domain
}
func deviceIP(i int) uint32 {
	// Сохраняем адреса выданных устройств. Вторая половина /15
	// даёт дополнительные слоты без использования broadcast.
	if i < 65533 {
		return 0x0a4d0002 + uint32(i)
	}
	return 0x0a4c0002 + uint32(i-65533)
}
func (d Device) address() string {
	a := deviceIP(d.Slot)
	return fmt.Sprintf("10.%d.%d.%d/15", byte(a>>16), byte(a>>8), byte(a))
}
func (s *Network) provision(k Key, m *Member) error {
	if !s.checkName(*m) {
		return denied
	}
	var err error
	m.Parent, err = issueParent(k, m.Issuer, s.Domain)
	return err
}
func (s *Network) assignDomain(k Key, d string) error {
	if !provider.Domain(d) || len(d) > 246 {
		return denied
	}
	s.Domain = d
	for i := range s.Members {
		m := &s.Members[i]
		var err error
		if m.Name, err = s.allocate(""); err != nil {
			return err
		}
		if err = s.provision(k, m); err != nil {
			return err
		}
	}
	return s.sign(k)
}
func (s *Network) validGrant(g Grant) bool {
	seen := make(map[string]bool, len(g.Nodes))
	for _, v := range g.Nodes {
		if s.member(v) == nil || seen[v] {
			return false
		}
		seen[v] = true
	}
	return g.Role == "join" || strings.TrimSpace(g.NodeName) == ""
}
