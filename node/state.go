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
	IPv6, Tunnel                         string
	Domain                               string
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
	IPv6, Tunnel   netip.Addr
	Name           string
	ID             string
	Key, Issuer    Key
	TLSPublic      Key
	TLSCert        []byte
	Parent         []byte
	Address, Panel netip.AddrPort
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
	index         *indices
	AuditHead     int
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
	Generation                      Key
	Private, Issuer, Salt, Password Key
	TLSPrivate                      Key
	Network                         Network
}
type Node struct {
	history  []delta
	snapshot *packed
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
func (s *Network) sign(k Key) error {
	if verifyKey(k) != s.Root {
		return denied
	}
	d := xlink.Directory{Start: uint64(now() - 60), End: uint64(time.Now().AddDate(1, 0, 0).Unix())}
	for _, m := range s.Members {
		d.Nodes = append(d.Nodes, xlink.Node{Key: m.Key, Name: m.Name, IPv6: m.IPv6, Tunnel: m.Tunnel, Addr: m.Address, Modes: 3})
	}
	b, err := d.Sign(signing(k))
	if err == nil {
		s.Signed = b
	}
	return err
}
func (s *Network) validate() error {
	if !s.reindex() {
		return denied
	}
	dir, e := xlink.Verify(s.Signed, provider.Trust{Root: s.Root}, uint64(now()))
	list := dir.Nodes
	if e != nil || len(list) != len(s.Members) || s.member(s.Manager) == nil || s.member(s.Main) == nil {
		return denied
	}
	ca, err := x509.ParseCertificate(s.TLSCA)
	if err != nil || !ca.IsCA {
		return denied
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	for i, v := range list {
		m := s.Members[i]
		parent, rest, err := provider.Decode(m.Parent)
		_, domain, named := provider.SplitName(m.Name)
		if s.Domain != "" && (!named || domain != s.Domain || parent.Name != domain+".xst") || s.Domain == "" && (m.Name != "" || parent.Name != "") {
			return denied
		}
		if m.verifyTLS(roots) != nil || v.Key != m.Key || v.Addr != m.Address || v.IPv6 != m.IPv6 || v.Tunnel != m.Tunnel || m.ID != id(v.Key) || v.Name != m.Name || err != nil || len(rest) != 0 || parent.Role != provider.Intermediate || parent.Key != m.Issuer || !ed25519.Verify(s.Root[:], m.Parent[:len(m.Parent)-64], m.Parent[len(m.Parent)-64:]) {
			return denied
		}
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
	ip6, _ := netip.ParseAddr(n.cfg.IPv6)
	tunnel, _ := netip.ParseAddr(n.cfg.Tunnel)
	return Member{IPv6: ip6, Tunnel: tunnel, ID: n.id, Key: pub(n.data.Private), Issuer: verifyKey(n.data.Issuer), TLSPublic: verifyKey(n.data.TLSPrivate), Address: n.cfg.address(n.cfg.Hub), Panel: n.cfg.address(n.cfg.HTTPS)}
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
	_, ok := s.indices().deviceIDs[id(k)]
	return ok
}
func (s *Network) add(m Member, k Key) error {
	if !m.Address.Addr().Is4() || m.Panel.Addr() != m.Address.Addr() || m.Panel.Port() == 0 || len(s.Members) >= xlink.MaxNodes || m.ID != id(m.Key) || s.member(m.ID) != nil || s.reserved(m.Key) || s.reserved(m.Issuer) || m.Key == m.Issuer {
		return denied
	}
	var e error
	if s.Domain != "" {
		if m.Name == "" {
			m.Name = s.availableLabel() + "." + s.Domain + ".xst"
		}
		if _, d, ok := provider.SplitName(m.Name); !ok || d != s.Domain {
			return denied
		}
	} else if m.Name != "" {
		return denied
	}
	m.Parent, e = issueParent(k, m.Issuer, s.Domain)
	if e != nil {
		return e
	}
	if e = s.issueTLS(k, &m); e != nil {
		return e
	}
	s.Members = append(s.Members, m)
	s.index = nil
	return s.sign(k)
}
func (n *Node) save(s Network) error {
	if !s.reindex() {
		return denied
	}
	d := n.data
	d.Network = s
	d.Generation = random()
	b, e := json.Marshal(d)
	if e == nil {
		e = write(n.path("state.json"), b)
	}
	if e == nil {
		n.data = d
		n.history = nil
		n.snapshot = nil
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
	s.push(e)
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
	s := n.data.Network.clone()
	previous := n.data.Issuer
	if e := f(&s); e != nil {
		n.data.Issuer = previous
		return e
	}
	s.Revision++
	if err := n.archive(n.data.Network); err != nil {
		n.data.Issuer = previous
		return err
	}
	s.record(actor, action, source)
	var e error
	if d, ok := difference(n.data.Network, s); ok && previous == n.data.Issuer {
		if !s.reindex() {
			return denied
		}
		e = n.persist(s, []delta{d})
	} else {
		e = n.save(s)
	}
	if e != nil {
		n.data.Issuer = previous
	}
	return e
}

func Open(c Config, join, pin string) (*Node, error) {
	for _, value := range []string{c.IPv6, c.Tunnel} {
		if value == "" {
			continue
		}
		addr, err := netip.ParseAddr(value)
		if err != nil || addr.IsUnspecified() || addr.IsMulticast() || addr.Is4In6() || addr.Zone() != "" || value == c.IPv6 && !addr.Is6() {
			return nil, errors.New("проверьте адреса XNODE_IPV6 и XNODE_TUNNEL")
		}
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
			if c.Domain == "" {
				c.Domain = "local"
			}
			if !provider.Domain(c.Domain) || len(c.Domain) > 246 {
				return nil, errors.New("неверный XNODE_DOMAIN")
			}
			k := random()
			if _, err := os.Lstat(n.path("root.key")); !errors.Is(err, os.ErrNotExist) {
				return nil, errors.New("найден корень без состояния сети")
			}
			if e = write(n.path("root.key"), k[:]); e != nil {
				return nil, e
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
		if e = n.replay(); e != nil {
			return nil, e
		}
	}
	s := &n.data.Network
	if c.Domain != "" && c.Domain != s.Domain {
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
	if m == nil || s.validate() != nil || m.Issuer != verifyKey(n.data.Issuer) || m.Address != n.member().Address || m.Panel != n.member().Panel || m.IPv6 != n.member().IPv6 || m.Tunnel != n.member().Tunnel || n.data.Password == (Key{}) {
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
		if len(s.Tokens) >= MaxTokens || len(g.Nodes) > xlink.MaxNodes || g.Label == "" || len(g.Label) > 64 || !utf8.ValidString(g.Label) || strings.IndexFunc(g.Label, unicode.IsControl) >= 0 || g.Until <= now() || g.Until > now()+365*86400 || g.Limit < 1 || g.Limit > 32 || g.Rights > 31 {
			return denied
		}
		kind := byte(invite.Bootstrap)
		switch g.Role {
		case "join":
			if len(s.Members) >= xlink.MaxNodes {
				return denied
			}
			if s.Domain != "" {
				if g.NodeLabel == "" {
					g.NodeLabel = s.availableLabel()
				}
				if !s.freeLabel(g.NodeLabel) {
					return denied
				}
			}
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
		seen := map[string]bool{}
		for _, v := range g.Nodes {
			if seen[v] {
				return denied
			}
			seen[v] = true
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
			if slot == MaxDevices {
				for i, old := range s.Devices {
					if grant := s.token(old.Token); grant != nil && grant.Until+300 < now() {
						slot = i
						break
					}
				}
				if slot == MaxDevices {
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
func deviceIP(slot int) uint32 {
	if slot >= 65533 {
		return 0x0a4c0002 + uint32(slot-65533)
	}
	return 0x0a4d0002 + uint32(slot)
}
func (d Device) address() string {
	a := deviceIP(d.Slot)
	return fmt.Sprintf("10.%d.%d.%d/15", byte(a>>16), byte(a>>8), byte(a))
}

func issueParent(k, issuer Key, domain string) ([]byte, error) {
	if domain != "" {
		domain += ".xst"
	}
	return (provider.Cert{Role: provider.Intermediate, Name: domain, Rights: 31, Key: issuer, Start: uint64(now() - 300), End: uint64(time.Now().AddDate(2, 0, 0).Unix())}).Sign(signing(k))
}
