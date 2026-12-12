package node

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"sync"

	"github.com/splify2/xsteer/noise"
)

const maxSnapshot = 256 << 20
const chunkSize = 8000

// После публикации срезы Network неизменяемы. Сжатие общей ревизии
// выполняется один раз вне блокировки панели.
type snapshot struct {
	once sync.Once
	data []byte
	err  error
}

func (p *snapshot) encode(s Network) ([]byte, error) {
	p.once.Do(func() {
		var b bytes.Buffer
		z, err := gzip.NewWriterLevel(&b, gzip.BestSpeed)
		if err == nil {
			err = json.NewEncoder(z).Encode(s)
		}
		if err == nil {
			err = z.Close()
		}
		if err != nil || b.Len() > maxSnapshot {
			p.err = denied
			return
		}
		p.data = b.Bytes()
	})
	return p.data, p.err
}
func unpack(data []byte) (Network, error) {
	var s Network
	z, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return s, err
	}
	defer z.Close()
	l := &io.LimitedReader{R: z, N: maxSnapshot + 1}
	d := json.NewDecoder(l)
	if d.Decode(&s) != nil || d.Decode(new(any)) != io.EOF || l.N <= 0 {
		return Network{}, denied
	}
	return s, nil
}

func sendParts(x *noise.Session, b []byte) error {
	for len(b) > chunkSize {
		if e := x.Write(part, 0, b[:chunkSize]); e != nil {
			return e
		}
		b = b[chunkSize:]
	}
	return x.Write(finish, 0, b)
}
func readParts(x *noise.Session, limit int) ([]byte, error) {
	var data []byte
	for {
		f, p, e := x.Read()
		if e != nil || f.ID != 0 || len(data)+len(p) > limit {
			return nil, denied
		}
		switch f.Op {
		case unchanged:
			if len(data) != 0 {
				return nil, denied
			}
			return bytes.Clone(p), nil
		case part:
			if len(p) != chunkSize {
				return nil, denied
			}
			data = append(data, p...)
		case finish:
			if len(p) == 0 || len(p) > chunkSize {
				return nil, denied
			}
			return append(data, p...), nil
		default:
			return nil, denied
		}
	}
}

// Перед первым перезаписанным событием каждого оборота сохраняем
// предыдущие 100 000 строк. Поле Source остаётся шифротекстом.
func (n *Node) archive(s Network) error {
	if len(s.Audit) != maxAudit || s.Cursor != 0 {
		return nil
	}
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	for _, event := range s.Audit {
		if err := encoder.Encode(event); err != nil {
			return err
		}
	}
	return write(n.path(fmt.Sprintf("audit-%020d.jsonl", s.Revision)), buf.Bytes())
}
