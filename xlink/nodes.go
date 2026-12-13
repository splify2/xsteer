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
const DirectoryMax = 40 + (1+48*4+2)*MaxNodes + 38 + 128*MaxSNI + 84 + 1 + 247 + (48+1+63+24)*MaxNodes

type Node struct {
	DisplayName, Country string
	Name                 string
	IPv4                 [4]byte
	IPv6                 [16]byte
	Tunnel               [4]byte
	Key                  [32]byte
	Addr                 netip.AddrPort
	Modes, Load          byte
	Rate, RTT            uint32
}
type Directory struct {
	Serial     uint64
	Main       [32]byte
	SNI        []string
	CAHash     [32]byte
	Pool       netip.Prefix
	Start, End uint64
	Nodes      []Node
}

func (d Directory) Sign(sk ed25519.PrivateKey) ([]byte, error) {
	if len(sk) != 64 || len(d.Nodes) == 0 || len(d.Nodes) > MaxNodes {
		return nil, provider.ErrCert
	}
	b := be.AppendUint64([]byte("XSN2"), d.Start)
	b = be.AppendUint64(b, d.End)
	_, domain, named := provider.SplitName(d.Nodes[0].Name)
	if len(d.SNI) > 0 {
		if !named || !d.validPolicy(false) {
			return nil, provider.ErrCert
		}
		b[3] = '4'
		b = append(b, d.CAHash[:]...)
		b = append(b, d.Pool.Addr().AsSlice()...)
		b = append(b, byte(d.Pool.Bits()), byte(len(d.SNI)))
		for _, name := range d.SNI {
			b = append(b, byte(len(name)))
			b = append(b, name...)
		}
		if d.Serial != 0 {
			b[3] = '5'
			b = be.AppendUint64(b, d.Serial)
			b = append(b, d.Main[:]...)
		}
	} else if d.Serial != 0 || d.Main != [32]byte{} {
		return nil, provider.ErrCert
	} else if named {
		b[3] = '3'
	}
	if named {
		b = append(b, byte(len(domain)))
		b = append(b, domain...)
	}
	for _, n := range d.Nodes {
		if !n.Addr.Addr().Is4() || !ValidDisplayName(n.DisplayName) || n.Country != "" && CountryName(n.Country) == "" || d.Serial == 0 && (n.Country != "" || n.DisplayName != "" || d.Main != [32]byte{}) {
			return nil, provider.ErrCert
		}
		b = append(b, n.Key[:]...)
		b = append(b, n.Addr.Addr().AsSlice()...)
		b = be.AppendUint16(b, n.Addr.Port())
		b = append(b, n.Modes, n.Load)
		b = be.AppendUint32(b, n.Rate)
		b = be.AppendUint32(b, n.RTT)
		if named {
			l, zone, ok := provider.SplitName(n.Name)
			if !ok || zone != domain {
				return nil, provider.ErrCert
			}
			b = append(b, byte(len(l)))
			b = append(b, l...)
			b = append(b, n.IPv4[:]...)
			b = append(b, n.IPv6[:]...)
			b = append(b, n.Tunnel[:]...)
			if d.Serial != 0 {
				b = append(b, byte(len(n.DisplayName)))
				b = append(b, n.DisplayName...)
				if n.Country == "" {
					b = append(b, 0, 0)
				} else {
					b = append(b, n.Country...)
				}
			}
		} else if n.Name != "" || n.IPv4 != [4]byte{} || n.IPv6 != [16]byte{} || n.Tunnel != [4]byte{} {
			return nil, provider.ErrCert
		}
	}
	b = append(b, ed25519.Sign(sk, b)...)
	_, e := Verify(b, provider.Trust{Root: [32]byte(sk[32:])}, d.Start)
	return b, e
}
func Verify(b []byte, t provider.Trust, now uint64) (Directory, error) {
	var d Directory
	if len(b) < 132 || len(b) > DirectoryMax || (string(b[:4]) != "XSN5" && string(b[:4]) != "XSN4" && string(b[:4]) != "XSN3" && string(b[:4]) != "XSN2") || t.Root == [32]byte{} || t.IsRevoked(t.Root) || !ed25519.Verify(t.Root[:], b[:len(b)-64], b[len(b)-64:]) {
		return d, provider.ErrCert
	}
	d.Start, d.End = be.Uint64(b[4:]), be.Uint64(b[12:])
	if now < d.Start || now >= d.End {
		return Directory{}, provider.ErrCert
	}
	p := b[20 : len(b)-64]
	domain := ""
	if b[3] >= '4' {
		d.CAHash = [32]byte(p)
		d.Pool = netip.PrefixFrom(netip.AddrFrom4([4]byte(p[32:])), int(p[36]))
		count := int(p[37])
		p = p[38:]
		for range count {
			if len(p) < 2 || int(p[0])+1 >= len(p) {
				return Directory{}, provider.ErrCert
			}
			d.SNI = append(d.SNI, string(p[1:1+int(p[0])]))
			p = p[1+int(p[0]):]
		}
		if b[3] == '5' {
			if len(p) < 41 {
				return Directory{}, provider.ErrCert
			}
			d.Serial, d.Main = be.Uint64(p), [32]byte(p[8:])
			p = p[40:]
			if d.Serial == 0 {
				return Directory{}, provider.ErrCert
			}
		}
		if !d.validPolicy(b[3] == '4') {
			return Directory{}, provider.ErrCert
		}
	}
	if b[3] != '2' {
		size := int(p[0])
		if len(p) <= size+1 {
			return Directory{}, provider.ErrCert
		}
		domain = string(p[1 : 1+size])
		p = p[1+size:]
		if !provider.Domain(domain) {
			return Directory{}, provider.ErrCert
		}
	}
	addresses := make(map[netip.AddrPort]bool)
	names := make(map[string]bool)
	keys := make(map[[32]byte]bool)
	for len(p) > 0 {
		if len(p) < 48 || len(addresses) >= MaxNodes {
			return Directory{}, provider.ErrCert
		}
		n := Node{Key: [32]byte(p), Addr: netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[32:])), be.Uint16(p[36:])), Modes: p[38], Load: p[39], Rate: be.Uint32(p[40:]), RTT: be.Uint32(p[44:])}
		p = p[48:]
		if domain != "" {
			if len(p) < 25 || len(p) < 25+int(p[0]) {
				return Directory{}, provider.ErrCert
			}
			size := int(p[0])
			label := string(p[1 : 1+size])
			if !provider.Label(label) {
				return Directory{}, provider.ErrCert
			}
			n.Name = label + "." + domain + ".xst"
			if _, _, ok := provider.SplitName(n.Name); !ok || names[n.Name] || keys[n.Key] {
				return Directory{}, provider.ErrCert
			}
			names[n.Name] = true
			keys[n.Key] = true
			p = p[1+size:]
			n.IPv4 = [4]byte(p)
			n.IPv6 = [16]byte(p[4:])
			n.Tunnel = [4]byte(p[20:])
			p = p[24:]
			if d.Serial != 0 {
				if len(p) < 3 || len(p) < int(p[0])+3 {
					return Directory{}, provider.ErrCert
				}
				end := 1 + int(p[0])
				n.DisplayName = string(p[1:end])
				if p[end] != 0 || p[end+1] != 0 {
					n.Country = string(p[end : end+2])
					if CountryName(n.Country) == "" {
						return Directory{}, provider.ErrCert
					}
				}
				if !ValidDisplayName(n.DisplayName) {
					return Directory{}, provider.ErrCert
				}
				p = p[end+2:]
			}
		}
		if n.Key == [32]byte{} || n.Addr.Port() == 0 || n.Addr.Addr().IsUnspecified() || n.Addr.Addr().IsMulticast() || n.Load > 100 || n.Modes < 1 || n.Modes > 3 {
			return Directory{}, provider.ErrCert
		}
		if addresses[n.Addr] {
			return Directory{}, provider.ErrCert
		}
		addresses[n.Addr] = true
		if !t.IsRevoked(n.Key) {
			d.Nodes = append(d.Nodes, n)
		}
	}
	if len(addresses) == 0 || d.Serial != 0 && d.Main == [32]byte{} {
		return Directory{}, provider.ErrCert
	}
	return d, nil
}
func (d Directory) Names() map[[32]byte]string {
	if len(d.Nodes) == 0 || d.Nodes[0].Name == "" {
		return nil
	}
	m := make(map[[32]byte]string, len(d.Nodes))
	for _, n := range d.Nodes {
		m[n.Key] = n.Name
	}
	return m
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
	if len(raw) >= 132 && (string(raw[:4]) == "XSN3" || string(raw[:4]) == "XSN4" || string(raw[:4]) == "XSN5") {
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

// Fragment передаёт за отчёт не более одной части. Полный каталог
// становится виден только после сборки и проверки подписи.
func Fragment(raw []byte, round uint32) []byte {
	if len(raw) <= 8000 {
		return raw
	}
	offset := int(round%uint32((len(raw)+7999)/8000)) * 8000
	if len(raw) > 65535 {
		b := be.AppendUint32([]byte("XSF5"), uint32(len(raw)))
		b = be.AppendUint32(b, uint32(offset))
		return append(b, raw[offset:min(offset+8000, len(raw))]...)
	}
	b := be.AppendUint16([]byte("XSF3"), uint16(len(raw)))
	b = be.AppendUint16(b, uint16(offset))
	return append(b, raw[offset:min(offset+8000, len(raw))]...)
}

type Assembly struct {
	data  []byte
	total int
}

func (a *Assembly) Add(b []byte) []byte {
	var n, off int
	switch {
	case len(b) >= 12 && string(b[:4]) == "XSF5":
		n, off = int(be.Uint32(b[4:])), int(be.Uint32(b[8:]))
		b = b[12:]
		if n <= 65535 || off < 0 {
			*a = Assembly{}
			return nil
		}
	case len(b) >= 8 && string(b[:4]) == "XSF3":
		n, off = int(be.Uint16(b[4:])), int(be.Uint16(b[6:]))
		b = b[8:]
	default:
		*a = Assembly{}
		return b
	}

	if off == 0 {
		*a = Assembly{total: n}
	}
	if n != a.total || n <= 8000 || n > DirectoryMax || off != len(a.data) || off >= n || len(b) != min(8000, n-off) {
		*a = Assembly{}
		return nil
	}
	a.data = append(a.data, b...)
	if len(a.data) < n {
		return nil
	}
	out := a.data
	*a = Assembly{}
	return out
}
