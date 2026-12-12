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

const MaxNodes = 256
const DirectoryMax = 84 + 248 + 144*MaxNodes

type Node struct {
	Name         string
	IPv6, Tunnel netip.Addr
	Key          [32]byte
	Addr         netip.AddrPort
	Modes, Load  byte
	Rate, RTT    uint32
}
type Directory struct {
	Start, End uint64
	Nodes      []Node
}

func (d Directory) Sign(sk ed25519.PrivateKey) ([]byte, error) {
	if len(sk) != 64 || len(d.Nodes) == 0 || len(d.Nodes) > MaxNodes {
		return nil, provider.ErrCert
	}
	b := be.AppendUint64([]byte("XSN2"), d.Start)
	b = be.AppendUint64(b, d.End)
	var domain string
	if d.Nodes[0].Name != "" {
		_, domain, _ = provider.SplitName(d.Nodes[0].Name)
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
		if domain != "" {
			label, suffix, ok := provider.SplitName(n.Name)
			if !ok || suffix != domain {
				return nil, provider.ErrCert
			}
			b = append(b, byte(len(label)))
			b = append(b, label...)
			for _, addr := range []netip.Addr{n.IPv6, n.Tunnel} {
				if addr.Zone() != "" || addr.IsMulticast() || addr.IsUnspecified() {
					return nil, provider.ErrCert
				}
				a := addr.As16()
				b = append(b, a[:]...)
			}
		} else if n.Name != "" || n.IPv6.IsValid() || n.Tunnel.IsValid() {
			return nil, provider.ErrCert
		}
	}
	b = append(b, ed25519.Sign(sk, b)...)
	_, e := Verify(b, provider.Trust{Root: [32]byte(sk[32:])}, d.Start)
	return b, e
}
func Verify(b []byte, t provider.Trust, now uint64) (Directory, error) {
	var d Directory
	if len(b) < 132 || len(b) > DirectoryMax || (string(b[:4]) != "XSN2" && string(b[:4]) != "XSN3") || t.Root == [32]byte{} || slices.Contains(t.Revoked, t.Root) || !ed25519.Verify(t.Root[:], b[:len(b)-64], b[len(b)-64:]) {
		return d, provider.ErrCert
	}
	d.Start, d.End = be.Uint64(b[4:]), be.Uint64(b[12:])
	if now < d.Start || now >= d.End {
		return Directory{}, provider.ErrCert
	}
	p := b[20 : len(b)-64]
	var domain string
	if b[3] == '3' {
		size := int(p[0])
		if size >= len(p) {
			return Directory{}, provider.ErrCert
		}
		domain = string(p[1 : 1+size])
		p = p[1+size:]
		if !provider.Domain(domain) {
			return Directory{}, provider.ErrCert
		}
	}
	seen := make(map[netip.AddrPort]bool)
	keys := make(map[[32]byte]bool)
	names := make(map[string]bool)
	if len(p) == 0 {
		return Directory{}, provider.ErrCert
	}
	for len(p) > 0 {
		if len(seen) >= MaxNodes || len(p) < 48 {
			return Directory{}, provider.ErrCert
		}
		n := Node{Key: [32]byte(p), Addr: netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[32:])), be.Uint16(p[36:])), Modes: p[38], Load: p[39], Rate: be.Uint32(p[40:]), RTT: be.Uint32(p[44:])}
		p = p[48:]
		if n.Key == [32]byte{} || n.Addr.Port() == 0 || n.Addr.Addr().IsUnspecified() || n.Addr.Addr().IsMulticast() || n.Load > 100 || n.Modes < 1 || n.Modes > 3 || seen[n.Addr] {
			return Directory{}, provider.ErrCert
		}
		seen[n.Addr] = true
		if domain != "" {
			if len(p) < 33 || int(p[0]) > len(p)-33 {
				return Directory{}, provider.ErrCert
			}
			label := string(p[1 : 1+int(p[0])])
			p = p[1+int(p[0]):]
			n.Name = label + "." + domain + ".xst"
			if !provider.Label(label) || len(n.Name) > 253 || keys[n.Key] || names[n.Name] {
				return Directory{}, provider.ErrCert
			}
			keys[n.Key], names[n.Name] = true, true
			for _, dst := range []*netip.Addr{&n.IPv6, &n.Tunnel} {
				if a := [16]byte(p); a != [16]byte{} {
					*dst = netip.AddrFrom16(a).Unmap()
					if dst.IsMulticast() || dst.IsUnspecified() {
						return Directory{}, provider.ErrCert
					}
				}
				p = p[16:]
			}
			if n.IPv6.Is4() {
				return Directory{}, provider.ErrCert
			}
		}
		if !slices.Contains(t.Revoked, n.Key) {
			d.Nodes = append(d.Nodes, n)
		}
	}
	return d, nil
}

// Bind переносит только проверенные имена в параметры рукопожатия.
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
	if len(raw) >= 4 && string(raw[:4]) == "XSN3" {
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
