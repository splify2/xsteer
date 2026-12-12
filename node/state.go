// Package node объединяет хаб, выпуск сертификатов и управление сетью.
package node

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/splify2/xsteer/invite"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
	"golang.org/x/crypto/argon2"
)

var denied = errors.New("операция не разрешена")
var be = binary.BigEndian

type Key = [32]byte
type Config struct {
	Domain                               string
	IPv4, IPv6                           netip.Addr
	Dir                                  string `json:"-"`
	IP                                   string
	HTTPS, Hub, HTTP, Resolver, Lossless int
	Directory, TOTP                      string
	TUN                                  bool
}

func (c Config) address(port int) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr(c.IP), uint16(port))
}

type Member struct {
	Name               string
	IPv4, IPv6, Tunnel netip.Addr
	ID                 string
	Key, Issuer        Key
	TLSPublic          Key
	TLSCert            []byte
	Parent             []byte
	Address, Panel     netip.AddrPort
}
type Metrics struct {
	Seen, Measured                                   int64
	Load, SyncRTT, RTT, Rate, Loss, Slow, Confidence int
}
type Grant struct {
	NodeLabel   string
	Label, Role string
	Until       int64
	Limit       int
	Rights      uint16
	Nodes       []string
}
type Token struct {
	Grant
	ID      string
	Digest  Key
	Used    int
	Revoked bool
}
type Device struct {
	ID, Token string
	Key       Key
	Slot      int
	Chain     []byte
	Revoked   bool
}
type Event struct {
	Time          int64
	Actor, Action string
	Source        []byte
}
type Network struct {
	Domain        string
	Revision      uint64
	Root          Key
	TLSCA         []byte
	Main, Manager string
	Members       []Member
	Signed        []byte
	Tokens        []Token
	Devices       []Device
	Audit         []Event
	AuditKey      Key
}
type local struct {
	Private, Issuer, Salt, Password Key
	TLSPrivate                      Key
	Network                         Network
}
type Node struct {
	cached   *provider.Trust
	syncMu   sync.Mutex
	active   int
	mu       sync.Mutex
	cfg      Config
	id       string
	data     local
	tls      *Certificates
	stats    map[string]Metrics
	lastSync time.Time
	web      *panel
}

func random() (k Key)                  { rand.Read(k[:]); return }
func id(k Key) string                  { return hex.EncodeToString(k[:6]) }
func pub(k Key) Key                    { p, _ := ecdh.X25519().NewPrivateKey(k[:]); return Key(p.PublicKey().Bytes()) }
func signing(k Key) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(k[:]) }
func verifyKey(k Key) Key              { return Key(signing(k)[32:]) }
func passwordHash(password string, salt Key) Key {
	return Key(argon2.IDKey([]byte(password), salt[:], 3, 64*1024, 1, 32))
}
func now() int64                        { return time.Now().Unix() }
func (n *Node) path(name string) string { return filepath.Join(n.cfg.Dir, name) }
func write(path string, b []byte) error {
	dir := filepath.Dir(path)
	f, e := os.CreateTemp(dir, ".xnode-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(b); e == nil {
		e = f.Sync()
	}
	if e = errors.Join(e, f.Close()); e != nil {
		return e
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func (s *Network) member(name string) *Member {
	for i := range s.Members {
		if s.Members[i].ID == name {
			return &s.Members[i]
		}
	}
	return nil
}
func (s *Network) token(name string) *Token {
	for i := range s.Tokens {
		if s.Tokens[i].ID == name {
			return &s.Tokens[i]
		}
	}
	return nil
}
func (s *Network) device(key Key) *Device {
	for i := range s.Devices {
		if s.Devices[i].Key == key {
			return &s.Devices[i]
		}
	}
	return nil
}
func (s *Network) sign(k Key) error {
	if verifyKey(k) != s.Root {
		return denied
	}
	d := xlink.Directory{Start: uint64(now() - 60), End: uint64(time.Now().AddDate(1, 0, 0).Unix())}
	for _, m := range s.Members {
		d.Nodes = append(d.Nodes, xlink.Node{Name: m.Name, Key: m.Key, Addr: m.Address, Modes: 3, IPv4: m.IPv4, IPv6: m.IPv6, Tunnel: m.Tunnel})
	}
	b, e := d.Sign(signing(k))
	if e != nil {
		return e
	}
	s.Signed = b
	return nil
}
func (s *Network) validate() error {
	d, e := xlink.Verify(s.Signed, provider.Trust{Root: s.Root}, uint64(now()))
	if e != nil || len(d.Nodes) != len(s.Members) || s.member(s.Manager) == nil || s.member(s.Main) == nil {
		return denied
	}
	ca, err := x509.ParseCertificate(s.TLSCA)
	if err != nil || !ca.IsCA {
		return denied
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	for i, v := range d.Nodes {
		m := s.Members[i]
		c, rest, e := provider.Decode(m.Parent)
		_, domain, named := provider.SplitName(v.Name)
		if e != nil || len(rest) > 0 || c.Role != provider.Intermediate || c.Key != m.Issuer ||
			(s.Domain != "" && (!named || domain != s.Domain || c.Name != domain+".xst")) || s.Domain == "" && (named || c.Name != "") ||
			m.Name != v.Name || m.IPv4 != v.IPv4 || m.IPv6 != v.IPv6 || m.Tunnel != v.Tunnel || m.verifyTLS(roots) != nil || v.Key != m.Key || v.Addr != m.Address || m.ID != id(v.Key) || m.Panel.Addr() != m.Address.Addr() ||
			!ed25519.Verify(s.Root[:], m.Parent[:len(m.Parent)-64], m.Parent[len(m.Parent)-64:]) {
			return denied
		}
	}
	return nil
}
func (s *Network) nextLabel(label string) (string, error) {
	used := map[string]bool{}
	for _, m := range s.Members {
		v, _, _ := provider.SplitName(m.Name)
		used[v] = true
	}
	for _, t := range s.Tokens {
		if t.Role == "join" && t.Used == 0 && !t.Revoked && t.Until > now() {
			used[t.NodeLabel] = true
		}
	}
	if len(used) >= xlink.MaxNodes {
		return "", denied
	}
	if label == "" {
		for i := 0; i < 26*26; i++ {
			label = string([]byte{'a' + byte(i/26), 'a' + byte(i%26)})
			if !used[label] {
				break
			}
		}
	}
	if !provider.Label(label) || used[label] || len(label)+5+len(s.Domain) > 253 {
		return "", denied
	}
	return label, nil
}
func (s *Network) assign(m *Member, idx int) error {
	if m.Name == "" {
		l, e := s.nextLabel("")
		if e != nil {
			return e
		}
		m.Name = l + "." + s.Domain + ".xst"
	}
	if _, d, ok := provider.SplitName(m.Name); !ok || d != s.Domain {
		return denied
	}
	if idx == 0 {
		m.Tunnel = netip.MustParseAddr("10.77.0.1")
	} else {
		m.Tunnel = netip.AddrFrom4([4]byte{10, 76, 0, byte(idx)})
	}
	return nil
}
func (n *Node) root() (k Key, e error) {
	b, e := os.ReadFile(n.path("root.key"))
	if e != nil || len(b) != 32 || verifyKey(Key(b)) != n.data.Network.Root {
		return k, denied
	}
	return Key(b), nil
}
func (n *Node) member() Member {
	return Member{IPv4: n.cfg.IPv4, IPv6: n.cfg.IPv6, ID: n.id, Key: pub(n.data.Private), Issuer: verifyKey(n.data.Issuer), TLSPublic: verifyKey(n.data.TLSPrivate), Address: n.cfg.address(n.cfg.Hub), Panel: n.cfg.address(n.cfg.HTTPS)}
}
func (s *Network) reserved(k Key) bool {
	if k == (Key{}) || k == s.Root || s.member(id(k)) != nil {
		return true
	}
	for _, m := range s.Members {
		if m.Issuer == k {
			return true
		}
	}
	for _, d := range s.Devices {
		if d.ID == id(k) {
			return true
		}
	}
	return false
}
func (s *Network) add(m Member, k Key) error {
	if !m.Address.Addr().Is4() || m.Panel.Addr() != m.Address.Addr() || m.Panel.Port() == 0 || len(s.Members) >= xlink.MaxNodes || m.ID != id(m.Key) || s.member(m.ID) != nil || s.reserved(m.Key) || s.reserved(m.Issuer) || m.Key == m.Issuer {
		return denied
	}
	var e error
	if e = s.assign(&m, len(s.Members)); e != nil {
		return e
	}
	m.Parent, e = issueParent(k, m.Issuer, s.Domain)
	if e != nil {
		return e
	}
	if e = s.issueTLS(k, &m); e != nil {
		return e
	}
	s.Members = append(s.Members, m)
	return s.sign(k)
}
func (n *Node) save(s Network) error {
	d := n.data
	d.Network = s
	b, e := json.Marshal(d)
	if e == nil {
		e = write(n.path("state.json"), b)
	}
	if e == nil {
		n.data = d
		n.cached = nil
	}
	return e
}
func (s *Network) record(actor, action, source string) {
	e := Event{Time: now(), Actor: actor, Action: action}
	if source != "" {
		a, _ := aes.NewCipher(s.AuditKey[:])
		g, _ := cipher.NewGCMWithRandomNonce(a)
		e.Source = g.Seal(nil, nil, []byte(source), []byte(actor))
	}
	s.Audit = append(s.Audit, e)
	if len(s.Audit) > 2048 {
		s.Audit = s.Audit[len(s.Audit)-2048:]
	}
}
func (s *Network) source(e Event) string {
	a, _ := aes.NewCipher(s.AuditKey[:])
	g, _ := cipher.NewGCMWithRandomNonce(a)
	b, _ := g.Open(nil, nil, e.Source, []byte(e.Actor))
	return string(b)
}

// Изменения сериализованы. Читатели видят новый снимок после записи на том.
func (n *Node) change(actor, action, source string, f func(*Network) error) error {
	n.mu.Lock()
	err := n.commit(actor, action, source, f)
	n.mu.Unlock()
	if err == nil && action != "Вход" && action != "Отказ во входе" {
		n.notify()
	}
	return err
}
func (n *Node) commit(actor, action, source string, f func(*Network) error) error {
	if n.data.Network.Manager != n.id {
		return denied
	}
	b, _ := json.Marshal(n.data.Network)
	var s Network
	if e := json.Unmarshal(b, &s); e != nil {
		return e
	}
	previous := n.data.Issuer
	if e := f(&s); e != nil {
		n.data.Issuer = previous
		return e
	}
	s.Revision++
	s.record(actor, action, source)
	e := n.save(s)
	if e != nil {
		n.data.Issuer = previous
	}
	return e
}

func Open(c Config, join, pin string) (*Node, error) {
	if c.Domain != "" && (!provider.Domain(c.Domain) || len(c.Domain) > 246) {
		return nil, errors.New("неверный XNODE_DOMAIN")
	}
	ip, e := netip.ParseAddr(c.IP)
	if e != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() {
		return nil, errors.New("задайте IPv4 ноды в XNODE_IP")
	}
	for _, p := range []int{c.HTTPS, c.HTTP, c.Hub} {
		if p < 1 || p > 65535 {
			return nil, errors.New("проверьте порты ноды")
		}
	}
	if e = os.MkdirAll(filepath.Join(c.Dir, "objects"), 0700); e != nil {
		return nil, e
	}
	n := &Node{cfg: c, stats: map[string]Metrics{}, lastSync: time.Now()}
	b, e := os.ReadFile(n.path("state.json"))
	if errors.Is(e, os.ErrNotExist) {
		secret := random()
		password := base64.RawURLEncoding.EncodeToString(secret[:18])
		n.data = local{Private: random(), TLSPrivate: random(), Issuer: random(), Salt: random()}
		n.data.Password = passwordHash(password, n.data.Salt)
		n.id = id(pub(n.data.Private))
		var s Network
		if join == "" {
			k := random()
			if _, err := os.Lstat(n.path("root.key")); !errors.Is(err, os.ErrNotExist) {
				return nil, errors.New("найден корень без состояния сети")
			}
			if e = write(n.path("root.key"), k[:]); e != nil {
				return nil, e
			}
			if c.Domain == "" {
				c.Domain = "local"
			}
			s = Network{Domain: c.Domain, Revision: 1, Root: verifyKey(k), Manager: n.id, Main: n.id, AuditKey: random()}
			if e = s.add(n.member(), k); e != nil {
				return nil, e
			}
			s.record("система", "Создана сеть", "")
		} else if s, e = n.join(join, pin); e != nil {
			return nil, e
		}
		if e = n.save(s); e != nil {
			return nil, e
		}
		log.Print("Первичный пароль администратора ", password)
	} else {
		if e != nil {
			return nil, e
		}
		if e = json.Unmarshal(b, &n.data); e != nil {
			return nil, denied
		}
		n.id = id(pub(n.data.Private))
	}
	s := &n.data.Network
	if s.Domain != "" && c.Domain != "" && c.Domain != s.Domain {
		return nil, errors.New("домен сети уже задан")
	}
	m := s.member(n.id)
	// В старом томе одиночной ноды все необходимые ключи есть локально.
	// Чужие ключи TLS для уже работающей группы здесь выпускать нельзя.
	upgrade := len(s.TLSCA) == 0
	if upgrade {
		if m == nil || len(s.Members) != 1 || s.Main != n.id || n.data.TLSPrivate != (Key{}) {
			return nil, errors.New("для прежней группы нод нужна повторная регистрация с TLS")
		}
		root, err := n.root()
		if err != nil {
			return nil, err
		}
		n.data.TLSPrivate = random()
		m.TLSPublic = verifyKey(n.data.TLSPrivate)
		if err := s.issueTLS(root, m); err != nil {
			return nil, err
		}
	}
	if s.Domain == "" && s.validate() == nil {
		if len(s.Members) != 1 || m == nil {
			return nil, errors.New("для именования старой группы требуется перевыпуск каталога на главной ноде")
		}
		k, err := n.root()
		if err != nil {
			return nil, err
		}
		s.Domain = c.Domain
		if s.Domain == "" {
			s.Domain = "local"
		}
		if err = s.assign(m, 0); err != nil {
			return nil, err
		}
		m.Parent, err = issueParent(k, m.Issuer, s.Domain)
		if err != nil {
			return nil, err
		}
		if err = s.sign(k); err != nil {
			return nil, err
		}
		upgrade = true
	}
	if m == nil || s.validate() != nil || m.Issuer != verifyKey(n.data.Issuer) || m.Address != n.member().Address || m.Panel != n.member().Panel || n.data.Password == (Key{}) {
		return nil, errors.New("состояние или адрес ноды не совпадает с подписанным списком")
	}
	if n.tls, e = certificates(c); e != nil {
		return nil, e
	}
	if e = n.installTLS(*m); e != nil {
		return nil, e
	}
	if upgrade {
		if e = n.save(*s); e != nil {
			return nil, e
		}
	}
	n.web = newPanel(n)
	return n, nil
}

func (n *Node) issue(g Grant, pin, source string) (string, error) {
	var link string
	e := n.change("администратор", "Выпуск приглашения · "+g.Label, source, func(s *Network) error {
		if len(s.Tokens) >= 1024 || len(g.Nodes) > xlink.MaxNodes || g.Label == "" || len(g.Label) > 64 || !utf8.ValidString(g.Label) || strings.IndexFunc(g.Label, unicode.IsControl) >= 0 || g.Until <= now() || g.Until > now()+365*86400 || g.Limit < 1 || g.Limit > 32 || g.Rights > 31 {
			return denied
		}
		kind := byte(invite.Bootstrap)
		switch g.Role {
		case "join":
			l, e := s.nextLabel(g.NodeLabel)
			if e != nil {
				return e
			}
			g.NodeLabel = l
			kind = invite.Join
			g.Limit = 1
			g.Rights = 0
		case "config":
			g.Rights = provider.Down
		case "device", "request", "admin":
			if g.Rights&provider.Tun == 0 {
				return denied
			}
		default:
			return denied
		}
		for _, v := range g.Nodes {
			if s.member(v) == nil {
				return denied
			}
		}
		raw := random()
		h := sha256.Sum256(raw[:])
		t := Token{ID: id(h), Digest: h, Grant: g}
		if s.token(t.ID) != nil || len(pin) > 128 {
			return denied
		}
		s.Tokens = append(s.Tokens, t)
		var e error
		link, e = (invite.Target{Name: s.member(n.id).Name, Address: n.cfg.address(n.cfg.HTTPS), Token: raw, Root: s.Root, Pin: n.tls.pin()}).Link(kind, pin)
		return e
	})
	return link, e
}
func (t *Token) allows(node string) bool {
	return t != nil && !t.Revoked && t.Until > now() && (len(t.Nodes) == 0 || slices.Contains(t.Nodes, node))
}
func (s *Network) redeem(raw Key, join bool) (*Token, error) {
	h := sha256.Sum256(raw[:])
	t := s.token(id(h))
	if t == nil || t.Digest != h || t.Revoked || t.Used >= t.Limit || t.Until <= now() || (t.Role == "join") != join {
		return nil, denied
	}
	t.Used++
	return t, nil
}
func (n *Node) approve(s *Network, d *Device) error {
	t := s.token(d.Token)
	if t == nil || t.Until <= now() || t.Revoked || d.Revoked || len(d.Chain) > 0 {
		return denied
	}
	role := byte(provider.Device)
	if t.Role == "admin" {
		role = provider.Admin
	}
	chain, e := (provider.Cert{Role: role, Key: d.Key, Rights: t.Rights, Start: uint64(now()), End: uint64(t.Until)}).Issue(signing(n.data.Issuer), s.member(n.id).Parent)
	if e == nil {
		d.Chain = chain
	}
	return e
}
func (n *Node) register(raw, key Key, source string) ([]byte, error) {
	var out []byte
	h := sha256.Sum256(raw[:])
	e := n.change(id(h), "Регистрация устройства · "+id(key), source, func(s *Network) error {
		t, e := s.redeem(raw, false)
		if e != nil || s.reserved(key) {
			return denied
		}
		var flags byte
		if t.Role == "config" {
			flags = 0x80
		} else {
			// Сохраняем номер слота до конца срока и тайм-аута сеанса.
			slot := len(s.Devices)
			if slot == 32 {
				for i, old := range s.Devices {
					if grant := s.token(old.Token); grant != nil && grant.Until+300 < now() {
						slot = i
						break
					}
				}
				if slot == 32 {
					return denied
				}
			}
			d := Device{ID: id(key), Token: t.ID, Key: key, Slot: slot}
			if t.Role != "request" {
				if e = n.approve(s, &d); e != nil {
					return e
				}
			}
			if slot == len(s.Devices) {
				s.Devices = append(s.Devices, d)
			} else {
				s.Devices[slot] = d
			}
		}
		for i, m := range s.Members {
			if t.allows(m.ID) && (m.ID == n.id || now()-n.stats[m.ID].Seen < 12) {
				out = append([]byte("XSB3"), s.Root[:]...)
				out = append(out, flags|0x40, byte(len(t.Label)))
				out = append(out, t.Label...)
				out = append(out, byte(i))
				out = be.AppendUint16(out, uint16(len(s.TLSCA)))
				out = append(out, s.TLSCA...)
				out = append(out, s.Signed...)
				return nil
			}
		}
		return denied
	})
	return out, e
}
func (d Device) address() string { return fmt.Sprintf("10.77.0.%d/24", 2+d.Slot) }

func issueParent(k, issuer Key, domain string) ([]byte, error) {
	return (provider.Cert{Role: provider.Intermediate, Name: domain + ".xst", Rights: 31, Key: issuer, Start: uint64(now() - 300), End: uint64(time.Now().AddDate(2, 0, 0).Unix())}).Sign(signing(k))
}
