package node

import (
	"encoding/json"
	"errors"
	"os"
)

// Короткий журнал и базовый снимок заменяются атомарно по отдельности.
// Случайная метка исключает применение старого журнала после записи нового снимка.
type journal struct {
	Generation Key
	Changes    []json.RawMessage
	bytes      int
}

func (n *Node) replay() error {
	b, e := os.ReadFile(n.path("changes.json"))
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	var j journal
	if e != nil || len(b) > 5<<20 || json.Unmarshal(b, &j) != nil || len(j.Changes) > 256 {
		return denied
	}
	if n.data.Generation == (Key{}) || j.Generation != n.data.Generation {
		return nil
	}
	for _, raw := range j.Changes {
		var d delta
		if json.Unmarshal(raw, &d) != nil || d.apply(&n.data.Network) != nil {
			return denied
		}
		j.bytes += len(raw)
	}
	n.journal = j
	return nil
}
func (n *Node) save(s Network) error { return n.persist(s, false) }
func (n *Node) persist(s Network, incremental bool) error {
	if s.reindex() != nil {
		return denied
	}
	d := n.data
	d.Network = s
	var diff []byte
	if incremental {
		diff = difference(&n.data.Network, &s)
	}
	var j journal
	path := n.path("state.json")
	var data []byte
	var err error
	if len(diff) > 4 && d.Generation != (Key{}) && len(n.journal.Changes) < 256 && n.journal.bytes+len(diff) <= 4<<20 {
		j = n.journal
		j.Generation = d.Generation
		j.Changes = append(j.Changes, json.RawMessage(diff[4:]))
		j.bytes += len(diff) - 4
		path = n.path("changes.json")
		data, err = json.Marshal(j)
	} else {
		d.Generation = random()
		data, err = json.Marshal(d)
	}
	if err != nil {
		return err
	}
	if e := n.archive(s); e != nil {
		return e
	}
	if e := write(path, data); e != nil {
		return e
	}
	n.data = d
	n.journal = j
	n.delta = diff
	n.snapshot = nil
	n.cached = nil
	return nil
}
