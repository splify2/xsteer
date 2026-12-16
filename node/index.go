package node

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/xlink"
	"os"
	"slices"
)

const maxTokens = 16384
const maxAudit = 100000

// Индексы содержат номера записей и не попадают в снимок.
type indexes struct {
	members, tokens, devices map[string]int
	keys                     map[Key]int
	revoked                  map[Key]bool
}

func (s *Network) reindex() error {
	if len(s.Members) > xlink.MaxNodes || len(s.Devices) > conf.DeviceMax || len(s.Tokens) > maxTokens || len(s.Audit) > maxAudit || s.AuditHead < 0 || s.AuditHead >= maxAudit || len(s.Audit) < maxAudit && s.AuditHead != 0 {
		return denied
	}
	ix := &indexes{make(map[string]int, len(s.Members)), make(map[string]int, len(s.Tokens)), make(map[string]int, len(s.Devices)), make(map[Key]int, len(s.Devices)), make(map[Key]bool)}
	for i, m := range s.Members {
		if _, ok := ix.members[m.ID]; ok {
			return denied
		}
		ix.members[m.ID] = i
	}
	for i := range s.Tokens {
		t := &s.Tokens[i]
		if _, ok := ix.tokens[t.ID]; ok || len(t.Nodes) > xlink.MaxNodes {
			return denied
		}
		ix.tokens[t.ID] = i
		if len(t.Nodes) > 0 && t.allowed == nil {
			t.allowed = make(map[string]bool, len(t.Nodes))
			for _, v := range t.Nodes {
				if _, ok := ix.members[v]; !ok || t.allowed[v] {
					return denied
				}
				t.allowed[v] = true
			}
		}
	}
	for i, d := range s.Devices {
		if d.Slot != i || d.ID != id(d.Key) {
			return denied
		}
		if _, ok := ix.devices[d.ID]; ok {
			return denied
		}
		ti, ok := ix.tokens[d.Token]
		if !ok {
			return denied
		}
		if d.Revoked || s.Tokens[ti].Revoked {
			ix.revoked[d.Key] = true
		}
		ix.devices[d.ID] = i
		ix.keys[d.Key] = i
	}
	s.index = ix
	return nil
}
func (s *Network) member(k string) *Member {
	if s.index == nil || len(s.index.members) != len(s.Members) {
		if s.reindex() != nil {
			return nil
		}
	}
	if i, ok := s.index.members[k]; ok {
		return &s.Members[i]
	}
	return nil
}
func (s *Network) token(k string) *Token {
	if s.index == nil || len(s.index.tokens) != len(s.Tokens) {
		if s.reindex() != nil {
			return nil
		}
	}
	if i, ok := s.index.tokens[k]; ok {
		return &s.Tokens[i]
	}
	return nil
}
func (s *Network) device(k Key) *Device {
	if s.index == nil || len(s.index.keys) != len(s.Devices) {
		if s.reindex() != nil {
			return nil
		}
	}
	if i, ok := s.index.keys[k]; ok {
		return &s.Devices[i]
	}
	return nil
}
func (s Network) clone() Network {
	// Цепочки, адреса и ограничения готовых записей неизменяемы.
	s.Members = slices.Clone(s.Members)
	s.Tokens = slices.Clone(s.Tokens)
	s.Devices = slices.Clone(s.Devices)
	s.Audit = slices.Clone(s.Audit)
	return s
}

func (s *Network) appendEvent(e Event) {
	if len(s.Audit) < maxAudit {
		s.Audit = append(s.Audit, e)
		return
	}
	s.Audit[s.AuditHead] = e
	s.AuditHead = (s.AuditHead + 1) % maxAudit
}
func (s *Network) recent(start, end int) []Event {
	out := make([]Event, 0, end-start)
	for i := start; i < end; i++ {
		out = append(out, s.Audit[(s.AuditHead+len(s.Audit)-1-i)%len(s.Audit)])
	}
	return out
}

// Последовательность ревизий позволяет отличить повтор при сбое во время замены state.json.
func (n *Node) archive(next Network) error {
	old := &n.data.Network
	if len(old.Audit) == 0 || next.Revision <= old.Revision+uint64(maxAudit-len(old.Audit)) {
		return nil
	}
	start := old.Revision + uint64(maxAudit-len(old.Audit))
	count := min(next.Revision-start, uint64(len(old.Audit)))
	var f *os.File
	for i := uint64(0); i < count; i++ {
		seq := start + i
		if f == nil || seq%maxAudit == 0 {
			if f != nil {
				if e := errors.Join(f.Sync(), f.Close()); e != nil {
					return e
				}
			}
			var e error
			f, e = os.OpenFile(n.path(fmt.Sprintf("audit-%08d.jsonl", seq/maxAudit)), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
			if e != nil {
				return e
			}
		}
		if e := json.NewEncoder(f).Encode(struct {
			Revision uint64
			Event
		}{seq + 1, old.Audit[(old.AuditHead+int(i))%maxAudit]}); e != nil {
			f.Close()
			return e
		}
	}
	return errors.Join(f.Sync(), f.Close())
}
