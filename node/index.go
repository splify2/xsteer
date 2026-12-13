package node

import (
	"slices"
	"strings"

	"github.com/splify2/xsteer/hub"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
)

const maxTokens = 16384
const maxAudit = 100000

// Индексы принадлежат конкретному опубликованному снимку. При копировании
// номера элементов сохраняются, указатели на срезы хранить здесь нельзя.
type index struct {
	members, tokens, devices map[string]int
	names                    map[Key]string
	blocked                  map[Key]bool
	access                   [][xlink.MaxNodes / 64]uint64
}

func (s *Network) reindex() error {
	if len(s.Traffic) > 64 {
		return denied
	}
	for _, r := range s.Traffic {
		if r.Protocol != 6 && r.Protocol != 17 || r.Port == 0 || r.Class > 2 {
			return denied
		}
	}
	if len(s.Members) > xlink.MaxNodes || len(s.Tokens) > maxTokens || len(s.Devices) > hub.DeviceSlots || s.Pool.IsValid() && len(s.Devices) > s.capacity() || len(s.Audit) > maxAudit || s.Cursor < 0 || s.Cursor >= maxAudit || len(s.Audit) < maxAudit && s.Cursor != 0 {
		return denied
	}
	v := index{
		members: make(map[string]int, len(s.Members)), tokens: make(map[string]int, len(s.Tokens)), devices: make(map[string]int, len(s.Devices)),
		names: make(map[Key]string, len(s.Members)), blocked: make(map[Key]bool),
		access: make([][xlink.MaxNodes / 64]uint64, len(s.Tokens)),
	}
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
		for _, id := range t.Nodes {
			j, ok := v.members[id]
			if !ok {
				return denied
			}
			v.access[i][j/64] |= 1 << (j % 64)
		}
	}
	for i, d := range s.Devices {
		if _, ok := v.devices[d.ID]; ok || d.ID != id(d.Key) || d.Slot != i || d.Kbps < 0 || d.Kbps > 10000000 {
			return denied
		}
		v.devices[d.ID] = i
		if j, ok := v.tokens[d.Token]; d.Revoked || !ok || s.Tokens[j].Revoked {
			v.blocked[d.Key] = true
		}
	}
	s.index = v
	return nil
}
func (s *Network) allows(t *Token, node string) bool {
	if t == nil || t.Revoked || t.Until <= now() {
		return false
	}
	i, hasToken := s.index.tokens[t.ID]
	j, hasNode := s.index.members[node]
	return hasToken && hasNode && (len(t.Nodes) == 0 || s.index.access[i][j/64]&(1<<(j%64)) != 0)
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
	s.SNI = slices.Clone(s.SNI)
	s.Retiring = slices.Clone(s.Retiring)
	s.Members = slices.Clone(s.Members)
	s.Devices = slices.Clone(s.Devices)
	s.Tokens = slices.Clone(s.Tokens)
	s.Audit = slices.Clone(s.Audit)
	return s
}

// userError несёт понятное администратору объяснение отказа.
type userError string

func (e userError) Error() string { return string(e) }

const (
	errNameBad   = userError("Имя сервера: латинские строчные буквы, цифры и дефис, до 63 знаков")
	errNameTaken = userError("Это имя уже занято сервером или неиспользованным приглашением. Оставьте поле пустым, и имя подберётся само")
)

func (s *Network) allocate(label string) (string, error) {
	label = strings.ToLower(strings.TrimSpace(label))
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
			return "", errNameBad
		}
		if !used[name] {
			return name, nil
		}
		if label != "" {
			return "", errNameTaken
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
func (s *Network) provision(k Key, m *Member) error {
	if !s.checkName(*m) {
		return denied
	}
	var err error
	m.Parent, err = issueParent(k, m.Issuer, s.Domain, s.RootUntil)
	if err == nil && s.cross() != nil {
		m.Bridge, err = (provider.Cert{Name: s.Domain, Key: m.Issuer, Role: provider.Intermediate, Rights: 31, Start: be.Uint64(s.Cross[8:]), End: be.Uint64(s.Cross[16:])}).Sign(signing(k))
	}
	return err
}
func (s *Network) assignDomain(k Key, d string) error {
	if !provider.Domain(d) || len(d) > 246 {
		return denied
	}
	old, err := xlink.Verify(s.Signed, provider.Trust{Root: s.Root}, uint64(now()))
	if err != nil || len(old.Nodes) != len(s.Members) {
		return denied
	}
	for i, m := range s.Members {
		v := old.Nodes[i]
		if v.Name != "" || v.Key != m.Key || v.Addr != m.Address || m.ID != id(v.Key) {
			return denied
		}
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
