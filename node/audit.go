package node

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
)

// Поля с ключами, списки доступа и цепочки после публикации неизменяемы.
func (s Network) clone() Network {
	s.Members = slices.Clone(s.Members)
	s.Tokens = slices.Clone(s.Tokens)
	s.Devices = slices.Clone(s.Devices)
	s.Audit = slices.Clone(s.Audit)
	return s
}
func (s *Network) push(e Event) {
	if len(s.Audit) < MaxAudit {
		s.Audit = append(s.Audit, e)
		return
	}
	s.Audit[s.AuditHead] = e
	s.AuditHead = (s.AuditHead + 1) % MaxAudit
}
func (s *Network) recent(skip, limit int) []Event {
	var events []Event
	for i := skip; i < min(len(s.Audit), skip+limit); i++ {
		events = append(events, s.Audit[(s.AuditHead+len(s.Audit)-1-i)%len(s.Audit)])
	}
	return events
}

// Сначала сохраняем вытесняемую запись. Источник остаётся шифротекстом.
// При повторе после сбоя номер ревизии позволяет распознать дубликат.
func (n *Node) archive(s Network) error {
	if len(s.Audit) < MaxAudit {
		return nil
	}
	path := n.path("audit.jsonl")
	if info, e := os.Stat(path); e == nil && info.Size() >= 32<<20 {
		if e = os.Rename(path, path+".1"); e != nil {
			return e
		}
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	entry := struct {
		Revision uint64
		Event
	}{s.Revision, s.Audit[s.AuditHead]}
	if e = json.NewEncoder(f).Encode(entry); e != nil {
		return fmt.Errorf("журнал: %w", e)
	}
	return f.Sync()
}
