package noise

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"

	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/wire"
	"golang.org/x/crypto/hkdf"
)

const DatagramMax = 1100

type DatagramConn interface {
	SendDatagram([]byte) error
	ReceiveDatagram(context.Context) ([]byte, error)
}

// У каждого направления один владелец. Потоковые ключи не применяются
// к датаграммам даже на первом пакете.
type Datagrams struct {
	ch             Channel
	service        byte
	tx, rx         *Keys
	seq, top, seen uint64
}

func (d *Datagrams) Close() { d.tx.Close(); d.rx.Close() }
func datagramKey(k *Keys, label string) (*Keys, error) {
	var buf [44]byte
	defer clear(buf[:])
	if _, e := io.ReadFull(hkdf.Expand(sha256.New, k.root[:], []byte(label)), buf[:]); e != nil {
		return nil, e
	}
	return newKeys(k.kind, buf[:32], buf[32:])
}
func (s *Session) Datagrams() (*Datagrams, error) {
	if s.Channel.Mask != provider.Lossless || s.Channel.Mode != 0 {
		return nil, ErrChannel
	}
	return deriveDatagrams(s.Tx, s.Rx, s.Channel, 5, "xsteer/2 xlossless")
}

func deriveDatagrams(tx, rx *Keys, ch Channel, service byte, label string) (*Datagrams, error) {
	a, e := datagramKey(tx, label)
	if e != nil {
		return nil, e
	}
	b, e := datagramKey(rx, label)
	if e != nil {
		a.Close()
		return nil, e
	}
	return &Datagrams{ch: ch, service: service, tx: a, rx: b}, nil
}
func (d *Datagrams) Seal(p []byte) ([]byte, error) {
	if len(p) == 0 || len(p) > DatagramMax || !d.ch.Valid() || d.seq == ^uint64(0) {
		return nil, ErrChannel
	}
	d.seq++
	r := make([]byte, len(p)+32)
	binary.BigEndian.PutUint64(r, d.seq)
	(wire.Frame{Service: d.service, Op: 1}).Put(r[8:])
	copy(r[16:], p)
	if _, e := d.tx.Seal(r[8:], 8+len(p), r[:8], d.seq); e != nil {
		return nil, e
	}
	return r, nil
}
func (d *Datagrams) Open(b []byte) ([]byte, error) {
	if len(b) <= 32 || len(b) > DatagramMax+32 || !d.ch.Valid() {
		return nil, ErrChannel
	}
	n := binary.BigEndian.Uint64(b)
	if n == 0 || n <= d.top && (d.top-n >= 64 || d.seen&(1<<(d.top-n)) != 0) {
		return nil, ErrAuth
	}
	plain, e := d.rx.Open(b[8:], b[:8], n)
	if e != nil {
		return nil, e
	}
	f, p, e := wire.ParseFrame(plain, d.service)
	if e != nil || f.Op != 1 || f.ID != 0 {
		return nil, ErrChannel
	}
	if n > d.top {
		d.seen <<= n - d.top
		d.top = n
	}
	d.seen |= 1 << (d.top - n)
	return p, nil
}
