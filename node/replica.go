package node

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/splify2/xsteer/noise"
)

const checkpointEvery = 256
const snapshotLimit = 256 << 20

// Одна операция панели или регистрации меняет не более одного токена и
// устройства. При изменении состава сети передаём новый подписанный снимок.
type delta struct {
	Revision   uint64
	Event      Event
	Token      *Token  `json:",omitempty"`
	Device     *Device `json:",omitempty"`
	TokenIndex int
}
type update struct {
	Full    *Network `json:",omitempty"`
	Changes []delta  `json:",omitempty"`
}
type journal struct {
	Generation Key
	Changes    []delta
}
type packed struct {
	once sync.Once
	data []byte
	err  error
}

func difference(old, s Network) (delta, bool) {
	if old.Revision == 0 || s.Revision != old.Revision+1 || old.Manager != s.Manager || old.Main != s.Main || !bytes.Equal(old.Signed, s.Signed) || len(s.Devices) < len(old.Devices) || len(s.Tokens) < len(old.Tokens) {
		return delta{}, false
	}
	d := delta{Revision: s.Revision, Event: s.recent(0, 1)[0]}
	for i := range s.Tokens {
		t := &s.Tokens[i]
		if i < len(old.Tokens) && old.Tokens[i].Used == t.Used && old.Tokens[i].Revoked == t.Revoked {
			continue
		}
		if d.Token != nil {
			return delta{}, false
		}
		d.Token = t
		d.TokenIndex = i
	}
	for i := range s.Devices {
		v := &s.Devices[i]
		if i < len(old.Devices) && v.Key == old.Devices[i].Key && v.Revoked == old.Devices[i].Revoked && len(v.Chain) == len(old.Devices[i].Chain) {
			continue
		}
		if d.Device != nil {
			return delta{}, false
		}
		d.Device = v
	}
	// Указатели в журнале не должны удерживать срезы предыдущих ревизий.
	if d.Device != nil {
		v := *d.Device
		d.Device = &v
	}
	if d.Token != nil {
		t := *d.Token
		d.Token = &t
	}
	return d, true
}
func (s *Network) apply(changes []delta) error {
	if len(changes) == 0 || len(changes) > checkpointEvery {
		return denied
	}
	for _, d := range changes {
		if d.Revision != s.Revision+1 || d.Revision == 0 {
			return denied
		}
		if d.Token != nil {
			i := d.TokenIndex
			if i < 0 || i >= MaxTokens || i > len(s.Tokens) || d.Token.ID != id(d.Token.Digest) || len(d.Token.Nodes) > 256 {
				return denied
			}
			if i == len(s.Tokens) {
				s.Tokens = append(s.Tokens, *d.Token)
			} else {
				s.Tokens[i] = *d.Token
			}
		}
		if d.Device != nil {
			i := d.Device.Slot
			if i < 0 || i >= MaxDevices || i > len(s.Devices) {
				return denied
			}
			if i == len(s.Devices) {
				s.Devices = append(s.Devices, *d.Device)
			} else {
				s.Devices[i] = *d.Device
			}
		}
		s.push(d.Event)
		s.Revision = d.Revision
	}
	if !s.reindex() {
		return denied
	}
	return nil
}
func (n *Node) journalPath(revision uint64) string {
	return n.path(fmt.Sprintf("change-%03d.json", revision%checkpointEvery))
}

// При пропуске файла нельзя открыть состояние до отзыва доступа.
// Собираем все пакеты текущего поколения и перестраиваем индексы один раз.
func (n *Node) replay() error {
	if n.data.Generation == (Key{}) {
		return nil
	}
	entries, err := os.ReadDir(n.cfg.Dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if ok, _ := filepath.Match("change-[0-9][0-9][0-9].json", entry.Name()); !ok {
			continue
		}
		path := n.path(entry.Name())
		b, err := os.ReadFile(path)
		var j journal
		if err != nil || json.Unmarshal(b, &j) != nil {
			return denied
		}
		if j.Generation != n.data.Generation {
			continue
		}
		if len(j.Changes) == 0 || len(n.history)+len(j.Changes) >= checkpointEvery ||
			path != n.journalPath(j.Changes[0].Revision) {
			return denied
		}
		n.history = append(n.history, j.Changes...)
	}
	if len(n.history) == 0 {
		return nil
	}
	slices.SortFunc(n.history, func(a, b delta) int { return cmp.Compare(a.Revision, b.Revision) })
	return n.data.Network.apply(n.history)
}
func (n *Node) persist(s Network, changes []delta) error {
	if n.data.Generation == (Key{}) || len(changes) == 0 || len(n.history)+len(changes) >= checkpointEvery {
		return n.save(s)
	}
	b, e := json.Marshal(journal{n.data.Generation, changes})
	if e != nil {
		return e
	}
	if e = write(n.journalPath(changes[0].Revision), b); e != nil {
		return e
	}
	n.data.Network = s
	n.history = append(n.history, changes...)
	n.snapshot = nil
	return nil
}
func compressUpdate(u update) ([]byte, error) {
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if e := json.NewEncoder(zw).Encode(u); e != nil {
		return nil, e
	}
	if e := zw.Close(); e != nil {
		return nil, e
	}
	return buf.Bytes(), nil
}
func unpack(b []byte) (update, error) {
	var u update
	r, e := gzip.NewReader(bytes.NewReader(b))
	if e != nil {
		return u, e
	}
	defer r.Close()
	data, e := io.ReadAll(io.LimitReader(r, snapshotLimit+1))
	if e != nil || len(data) > snapshotLimit || json.Unmarshal(data, &u) != nil || (u.Full == nil) == (len(u.Changes) == 0) {
		return update{}, denied
	}
	return u, nil
}

// При одном запросе версии от нескольких реплик полная упаковка выполняется один раз.
func (n *Node) pack(base uint64) ([]byte, error) {
	n.mu.Lock()
	s := n.data.Network
	if base != 0 && base < s.Revision && s.Revision-base <= uint64(len(n.history)) {
		changes := slices.Clone(n.history[len(n.history)-int(s.Revision-base):])
		n.mu.Unlock()
		return compressUpdate(update{Changes: changes})
	}
	if n.snapshot == nil {
		n.snapshot = &packed{}
	}
	p := n.snapshot
	n.mu.Unlock()
	p.once.Do(func() { p.data, p.err = compressUpdate(update{Full: &s}) })
	return p.data, p.err
}
func chunks(x *noise.Session, last byte, b []byte) error {
	for len(b) > 8000 {
		if err := x.Write(part, 0, b[:8000]); err != nil {
			return err
		}
		b = b[8000:]
	}
	return x.Write(last, 0, b)
}
