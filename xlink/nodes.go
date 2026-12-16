package xlink

import (
	"crypto/ed25519"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/splify2/xsteer/provider"
)

const MaxNodes = 256
const DirectoryMax = 84 + 252 + 137*MaxNodes

type Node struct {
	Name               string
	IPv4, IPv6, Tunnel netip.Addr
	Key                [32]byte
	Addr               netip.AddrPort
	Modes, Load        byte
	Rate, RTT          uint32
}
type Directory struct {
	Start, End uint64
	Nodes      []Node
	byKey      map[[32]byte]int
	byName     map[string]int
}

func (d Directory) Sign(sk ed25519.PrivateKey) ([]byte, error) {
	if len(sk) != 64 || len(d.Nodes) == 0 || len(d.Nodes) > MaxNodes {
		return nil, provider.ErrCert
	}
	b := be.AppendUint64([]byte("XSN2"), d.Start)
	b = be.AppendUint64(b, d.End)
	_, domain, named := provider.SplitName(d.Nodes[0].Name)
	if named {
		b[3] = '3'
		b = append(b, byte(len(domain)))
		b = append(b, domain...)
	}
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
		if named {
			label, zone, ok := provider.SplitName(n.Name)
			if !ok || zone != domain {
				return nil, provider.ErrCert
			}
			b = append(b, byte(len(label)))
			b = append(b, label...)
			var flags byte
			at := len(b)
			b = append(b, 0)
			for i, a := range []netip.Addr{n.IPv4, n.IPv6, n.Tunnel} {
				if !a.IsValid() {
					continue
				}
				if a.Is6() != (i == 1) || a.Zone() != "" {
					return nil, provider.ErrCert
				}
				flags |= 1 << i
				b = append(b, a.AsSlice()...)
			}
			b[at] = flags
		} else if n.Name != "" || n.IPv4.IsValid() || n.IPv6.IsValid() || n.Tunnel.IsValid() {
			return nil, provider.ErrCert
		}
	}
	b = append(b, ed25519.Sign(sk, b)...)
	_, e := Verify(b, provider.Trust{Root: [32]byte(sk[32:])}, d.Start)
	return b, e
}
func Verify(b []byte, t provider.Trust, now uint64) (Directory, error) {
	var d Directory
	fail := provider.ErrCert
	if len(b) < 132 || len(b) > DirectoryMax || t.Root == [32]byte{} || t.IsRevoked(t.Root) || !ed25519.Verify(t.Root[:], b[:len(b)-64], b[len(b)-64:]) {
		return d, fail
	}
	d.Start, d.End = be.Uint64(b[4:]), be.Uint64(b[12:])
	if now < d.Start || now >= d.End {
		return Directory{}, fail
	}
	p := b[20 : len(b)-64]
	var domain string
	switch string(b[:4]) {
	case "XSN2":
	case "XSN3":
		l := int(p[0])
		if l+1 >= len(p) {
			return Directory{}, fail
		}
		domain = string(p[1 : 1+l])
		p = p[1+l:]
		if !provider.Domain(domain) {
			return Directory{}, fail
		}
	default:
		return Directory{}, fail
	}
	keys := make(map[[32]byte]bool)
	addrs := make(map[netip.AddrPort]bool)
	names := make(map[string]bool)
	d.byKey = make(map[[32]byte]int)
	d.byName = make(map[string]int)
	for len(p) > 0 {
		if len(p) < 48 || len(addrs) >= MaxNodes {
			return Directory{}, fail
		}
		n := Node{Key: [32]byte(p), Addr: netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[32:])), be.Uint16(p[36:])), Modes: p[38], Load: p[39], Rate: be.Uint32(p[40:]), RTT: be.Uint32(p[44:])}
		p = p[48:]
		if n.Key == [32]byte{} || n.Addr.Port() == 0 || n.Addr.Addr().IsUnspecified() || n.Addr.Addr().IsMulticast() || n.Load > 100 || n.Modes < 1 || n.Modes > 3 || addrs[n.Addr] || domain != "" && keys[n.Key] {
			return Directory{}, fail
		}
		addrs[n.Addr], keys[n.Key] = true, true
		if domain != "" {
			if len(p) < 2 || int(p[0])+2 > len(p) {
				return Directory{}, fail
			}
			l := int(p[0])
			label := string(p[1 : l+1])
			flags := p[1+l]
			p = p[2+l:]
			n.Name = label + "." + domain + ".xst"
			if !provider.Label(label) || len(n.Name) > 253 || flags > 7 || names[n.Name] {
				return Directory{}, fail
			}
			names[n.Name] = true
			for i, dst := range []*netip.Addr{&n.IPv4, &n.IPv6, &n.Tunnel} {
				if flags&(1<<i) == 0 {
					continue
				}
				size := 4
				if i == 1 {
					size = 16
				}
				if len(p) < size {
					return Directory{}, fail
				}
				*dst, _ = netip.AddrFromSlice(p[:size])
				p = p[size:]
				if dst.IsUnspecified() || dst.IsMulticast() || dst.Is4In6() {
					return Directory{}, fail
				}
			}
		}
		if !t.IsRevoked(n.Key) {
			if _, ok := d.byKey[n.Key]; !ok {
				d.byKey[n.Key] = len(d.Nodes)
			}
			if n.Name != "" {
				d.byName[n.Name] = len(d.Nodes)
			}
			d.Nodes = append(d.Nodes, n)
		}
	}
	return d, nil
}

// Bind передаёт в рукопожатие только проверенные имена и срок каталога.
func (d Directory) Bind(t *provider.Trust) {
	if len(d.Nodes) == 0 || d.Nodes[0].Name == "" {
		return
	}
	t.Names = make(map[[32]byte]string, len(d.Nodes))
	t.NamesUntil = d.End
	for _, n := range d.Nodes {
		t.Names[n.Key] = n.Name
	}
}
func (d Directory) Named(name string) (Node, bool) {
	if d.byName != nil {
		if i, ok := d.byName[name]; ok {
			return d.Nodes[i], true
		}
		return Node{}, false
	}
	for _, n := range d.Nodes {
		if n.Name == name && name != "" {
			return n, true
		}
	}
	return Node{}, false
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
	if d.byKey != nil {
		if i, ok := d.byKey[key]; ok {
			return d.Nodes[i], true
		}
		return Node{}, false
	}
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
	if len(raw) >= 132 && string(raw[:4]) == "XSN3" {
		return raw
	}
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
	if e != nil || string(raw[:4]) != "XSN2" || len(quality) != (n-84)/48*8 {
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

// Part переносит каталог частями в пяти последовательных отчётах из пятнадцати.
func Part(raw []byte, id uint32) []byte {
	off := int((id-1)%15) * 8000
	if off >= len(raw) {
		return nil
	}
	if len(raw) <= 8000 {
		return raw
	}
	b := be.AppendUint16([]byte("XSF3"), uint16(len(raw)))
	b = be.AppendUint16(b, uint16(off))
	return append(b, raw[off:min(off+8000, len(raw))]...)
}

type Assembly struct {
	data  []byte
	total int
}

func (a *Assembly) Add(b []byte) []byte {
	if len(b) < 8 || string(b[:4]) != "XSF3" {
		return b
	}
	n, off := int(be.Uint16(b[4:])), int(be.Uint16(b[6:]))
	if off == 0 {
		a.data = nil
		a.total = n
	}
	if n <= 8000 || n > DirectoryMax || a.total != n || len(a.data) != off || len(b)-8 != min(8000, n-off) {
		return nil
	}
	a.data = append(a.data, b[8:]...)
	if len(a.data) != n {
		return nil
	}
	out := a.data
	a.data = nil
	return out
}
