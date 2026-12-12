package xlink

import (
	"crypto/ed25519"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/splify2/xsteer/provider"
)

const MaxNodes = 8
const DirectoryMax = 20 + 48*MaxNodes + 64

type Node struct {
	Key         [32]byte
	Addr        netip.AddrPort
	Modes, Load byte
	Rate, RTT   uint32
}
type Directory struct {
	Start, End uint64
	Nodes      []Node
}

func (d Directory) Sign(sk ed25519.PrivateKey) ([]byte, error) {
	if len(sk) != 64 || len(d.Nodes) > MaxNodes {
		return nil, provider.ErrCert
	}
	b := be.AppendUint64([]byte("XSN2"), d.Start)
	b = be.AppendUint64(b, d.End)
	for _, n := range d.Nodes {
		if !n.Addr.Addr().Is4() {
			return nil, provider.ErrCert
		}
		b = append(b, n.Key[:]...)
		b = append(b, n.Addr.Addr().AsSlice()...)
		b = be.AppendUint16(b, n.Addr.Port())
		b = append(b, n.Modes, n.Load)
		b = be.AppendUint32(b, n.Rate)
		b = be.AppendUint32(b, n.RTT)
	}
	b = append(b, ed25519.Sign(sk, b)...)
	_, e := Verify(b, provider.Trust{Root: [32]byte(sk[32:])}, d.Start)
	return b, e
}
func Verify(b []byte, t provider.Trust, now uint64) (Directory, error) {
	var d Directory
	if len(b) < 132 || len(b) > DirectoryMax || (len(b)-84)%48 != 0 || string(b[:4]) != "XSN2" || t.Root == [32]byte{} || slices.Contains(t.Revoked, t.Root) || !ed25519.Verify(t.Root[:], b[:len(b)-64], b[len(b)-64:]) {
		return d, provider.ErrCert
	}
	d.Start, d.End = be.Uint64(b[4:]), be.Uint64(b[12:])
	if now < d.Start || now >= d.End {
		return Directory{}, provider.ErrCert
	}
	for p := b[20 : len(b)-64]; len(p) > 0; p = p[48:] {
		n := Node{[32]byte(p), netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[32:])), be.Uint16(p[36:])), p[38], p[39], be.Uint32(p[40:]), be.Uint32(p[44:])}
		if n.Key == [32]byte{} || n.Addr.Port() == 0 || n.Addr.Addr().IsUnspecified() || n.Addr.Addr().IsMulticast() || n.Load > 100 || n.Modes < 1 || n.Modes > 3 {
			return Directory{}, provider.ErrCert
		}
		for _, prev := range d.Nodes {
			if prev.Addr == n.Addr {
				return Directory{}, provider.ErrCert
			}
		}
		if !slices.Contains(t.Revoked, n.Key) {
			d.Nodes = append(d.Nodes, n)
		}
	}
	return d, nil
}
func Load(dir string, t provider.Trust) (Directory, []byte) {
	if dir == "" {
		return Directory{}, nil
	}
	f, e := os.Open(filepath.Join(dir, "nodes.xsn"))
	if e != nil {
		return Directory{}, nil
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, DirectoryMax+1))
	if e != nil {
		return Directory{}, nil
	}
	d, e := Verify(b, t, uint64(time.Now().Unix()))
	if e != nil {
		return Directory{}, nil
	}
	return d, b
}
func (d Directory) Find(key [32]byte) (Node, bool) {
	for _, n := range d.Nodes {
		if n.Key == key {
			return n, true
		}
	}
	return Node{}, false
}

type Path struct {
	Key       [32]byte
	Addr      netip.AddrPort
	Transport byte
}
type Quality struct{ Rate, RTT uint32 }

func (q Quality) score() uint64 { return uint64(q.Rate) * 100000 / (100000 + uint64(q.RTT)) }
func Better(q, base Quality, home bool, shelf uint32) bool {
	if q.Rate < 256 || q.RTT == 0 {
		return false
	}
	if home {
		return uint64(q.Rate)*2 >= uint64(shelf)*3 && q.score()*10 >= base.score()*9
	}
	return uint64(q.Rate)*4 >= uint64(base.Rate)*5 && q.score()*5 >= base.score()*6
}

// Не более трёх новых путей и одной контрольной пробы за раунд.
// Без потерь требуем независимого подтверждения полки активной пробой.
func Choose(cur Path, paths []Path, base Quality, confirmed, home bool, shelf uint32, measure func(Path) (Quality, error)) (Path, Quality, bool) {
	var best Path
	var q Quality
	if !confirmed && !home {
		check, e := measure(cur)
		if e != nil || check.Rate == 0 || uint64(check.Rate)*2 > uint64(base.Rate)*3 {
			return best, q, false
		}
	}
	for _, p := range paths[:min(len(paths), 3)] {
		v, e := measure(p)
		if e != nil || !Better(v, base, home, shelf) {
			continue
		}
		if !confirmed && !home && uint64(v.Rate) < uint64(base.Rate)*2 {
			continue
		}
		if v.score() > q.score() {
			best, q = p, v
		}
	}
	return best, q, q.Rate != 0
}

// UpdateDirectory добавляет замеры хаба по ключу, сохраняя исходный
// порядок записей, включая локально отозванные. raw уже проверен Load.
func UpdateDirectory(raw []byte, links map[ID]Report) []byte {
	if len(raw) < 132 || len(raw) > DirectoryMax || (len(raw)-84)%48 != 0 {
		return nil
	}
	b := be.AppendUint16([]byte("XSQ2"), uint16(len(raw)))
	b = append(b, raw...)
	for p := raw[20 : len(raw)-64]; len(p) > 0; p = p[48:] {
		id := ID{Key: [32]byte(p)}
		q := links[id]
		if q.Rate == 0 {
			id.Conn = 1
			q = links[id]
		}
		b = be.AppendUint32(b, q.Rate)
		b = be.AppendUint32(b, q.RTT)
	}
	return b
}

// ReadDirectory доверяет адреса и транспорты только CA. Замеры хаба
// могут лишь уточнить порядок коротких проб на клиенте.
func ReadDirectory(b []byte, t provider.Trust, now uint64) (Directory, error) {
	if len(b) < 6 || string(b[:4]) != "XSQ2" {
		return Verify(b, t, now)
	}
	n := int(be.Uint16(b[4:]))
	if n > len(b)-6 {
		return Directory{}, provider.ErrCert
	}
	raw, quality := b[6:6+n], b[6+n:]
	d, e := Verify(raw, t, now)
	if e != nil || len(quality) != (n-84)/48*8 {
		return Directory{}, provider.ErrCert
	}
	for i := 0; i < len(quality)/8; i++ {
		rate, rtt := be.Uint32(quality[8*i:]), be.Uint32(quality[8*i+4:])
		if rate == 0 || rtt == 0 {
			continue
		}
		for j := range d.Nodes {
			v := &d.Nodes[j]
			if v.Key != [32]byte(raw[20+48*i:]) {
				continue
			}
			if v.Rate == 0 || v.Rate > rate {
				v.Rate = rate
			}
			v.RTT = max(v.RTT, rtt)
		}
	}
	return d, nil
}
