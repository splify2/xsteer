package node

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"github.com/splify2/xsteer/conf"
	"io"
	"slices"
	"sync"
)

// В полном состоянии возможны 16384 списка из 256 ID, журнал и цепочки.
// Ограничиваем отдельно размер на проводе и после распаковки.
const maxCompressed = 128 << 20
const maxSnapshot = 256 << 20

type snapshot struct {
	once sync.Once
	data []byte
	err  error
}

func (c *snapshot) encode(s Network) ([]byte, error) {
	c.once.Do(func() {
		var b bytes.Buffer
		w, _ := gzip.NewWriterLevel(&b, gzip.BestSpeed)
		if c.err = json.NewEncoder(w).Encode(s); c.err != nil {
			return
		}
		if c.err = w.Close(); c.err != nil {
			return
		}
		if b.Len() > maxCompressed {
			c.err = denied
			return
		}
		c.data = b.Bytes()
	})
	return c.data, c.err
}

// Единственная транзакция меняет до одной записи каждого типа.
// При смене состава, ключей, управляющей или пропуске ревизий передаём полный снимок.
type delta struct {
	Base       uint64
	Event      Event
	Token      *Token
	TokenIndex int
	Device     *Device
}

func difference(old, next *Network) []byte {
	if old.Revision == 0 || next.Revision != old.Revision+1 || next.Manager != old.Manager || next.Main != old.Main ||
		!bytes.Equal(old.Signed, next.Signed) || len(next.Tokens) < len(old.Tokens) || len(next.Devices) < len(old.Devices) ||
		len(next.Audit) != min(len(old.Audit)+1, maxAudit) {
		return nil
	}
	d := delta{Base: old.Revision, Event: next.recent(0, 1)[0]}
	for i := range next.Tokens {
		t := &next.Tokens[i]
		if i < len(old.Tokens) {
			v := &old.Tokens[i]
			if v.ID != t.ID || v.Digest != t.Digest || v.Role != t.Role || v.Label != t.Label || v.Rights != t.Rights || v.Until != t.Until || v.Limit != t.Limit || v.NodeLabel != t.NodeLabel || !slices.Equal(v.Nodes, t.Nodes) {
				return nil
			}
			if v.Used == t.Used && v.Revoked == t.Revoked {
				continue
			}
		}
		if d.Token != nil {
			return nil
		}
		d.TokenIndex, d.Token = i, t
	}
	for i := range next.Devices {
		v := &next.Devices[i]
		if i < len(old.Devices) {
			prev := &old.Devices[i]
			if v.Key == prev.Key && v.Token == prev.Token && v.Revoked == prev.Revoked && bytes.Equal(v.Chain, prev.Chain) {
				continue
			}
		}
		if d.Device != nil {
			return nil
		}
		d.Device = v
	}
	b, e := json.Marshal(d)
	if e != nil || len(b) > 64<<10 {
		return nil
	}
	return append([]byte("XSD3"), b...)
}
func (d delta) apply(next *Network) error {
	if d.Base != next.Revision || d.Base == 0 {
		return denied
	}
	if d.Token != nil {
		i := d.TokenIndex
		if i < 0 || i > len(next.Tokens) || i >= maxTokens {
			return denied
		}
		if i == len(next.Tokens) {
			next.Tokens = append(next.Tokens, *d.Token)
		} else {
			if next.Tokens[i].ID != d.Token.ID {
				return denied
			}
			next.Tokens[i] = *d.Token
		}
	}
	if d.Device != nil {
		i := d.Device.Slot
		if i < 0 || i > len(next.Devices) || i >= conf.DeviceMax {
			return denied
		}
		if i == len(next.Devices) {
			next.Devices = append(next.Devices, *d.Device)
		} else {
			next.Devices[i] = *d.Device
		}
	}
	next.appendEvent(d.Event)
	next.Revision++
	return nil
}
func decodeSnapshot(old Network, data []byte) (Network, error) {
	var next Network
	if bytes.HasPrefix(data, []byte("XSD3")) {
		var d delta
		if len(data) > 4+(64<<10) || json.Unmarshal(data[4:], &d) != nil {
			return next, denied
		}
		next = old.clone()
		err := d.apply(&next)
		return next, err
	}
	r, e := gzip.NewReader(bytes.NewReader(data))
	if e != nil {
		return next, e
	}
	defer r.Close()
	input := &io.LimitedReader{R: r, N: maxSnapshot + 1}
	dec := json.NewDecoder(input)
	if dec.Decode(&next) != nil || dec.Decode(new(any)) != io.EOF || input.N <= 0 {
		return Network{}, denied
	}
	return next, nil
}
