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
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/splify2/xsteer/hub"
	"github.com/splify2/xsteer/internal/qos"
	"github.com/splify2/xsteer/invite"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
	"golang.org/x/crypto/argon2"
)

var denied = errors.New("операция не разрешена")
var be = binary.BigEndian

type Key = [32]byte
type Config struct {
	DSCP, Queue                          string
	BulkPaths                            int
	UpdateKey                            string
	Egress, Pool                         string
	Internal4, Internal6                 string
	Dir                                  string `json:"-"`
	IP, Domain, SNI                      string
	HTTPS, Hub, HTTP, Resolver, Lossless int
	Directory, TOTP                      string
	TUN                                  bool
}

func (c Config) address(port int) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr(c.IP), uint16(port))
}

type Member struct {
	DisplayName, Country string
	Bridge               []byte
	Port                 uint16
	Disabled             bool
	Load                 byte
	LinkKbps, Override   uint32
	ServerName           string
	IPv4                 [4]byte
	IPv6                 [16]byte
	HasTunnel            bool
	Name                 string
	Tunnel               [4]byte
	ID                   string
	Key, Issuer          Key
	TLSPublic            Key
	TLSCert              []byte
	Parent               []byte
	Address, Panel       netip.AddrPort
}
type Metrics struct {
	Admission                                        hub.AdmissionStats
	PanelPin                                         Key
	HubUntil                                         uint64
	LinkKbps                                         uint32
	Probed                                           int64
	Connections                                      int
	Classes, ClientClasses                           qos.Stats
	Seen, Measured                                   int64
	Load, SyncRTT, RTT, Rate, Loss, Slow, Confidence int
}

type Grant struct {
	DisplayName, Country string
	Full                 bool
	Exit                 string
	SNI                  string
	NodeName             string
	Label, Role          string
	Until                int64
	Limit                int
	Rights               uint16
	Nodes                []string
}
type Token struct {
	Grant
	ID      string
	Digest  Key
	Used    int
	Revoked bool
}
type Device struct {
	Catalog   uint64 `json:",omitempty"`
	Egress    bool
	Kbps      int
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
	// Приложение к ответу pull. На диск и в bootstrap не попадает.
	Revocations   []byte `json:",omitempty"`
	Previous      Key
	Cross         []byte
	RootUntil     uint64
	Roster        []byte
	Traffic       []qos.Rule
	Serial        uint64
	Retiring      []retiringName
	SNI           []string
	Pool          netip.Prefix
	index         index
	Domain        string
	Cursor        int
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
	paths      map[string]*telemetry
	receipts   map[string]uint64
	crl        []byte
	pruneAt    uint64
	renewAt    int64
	routes     routing
	traffic    map[string]usage
	leaves     atomic.Pointer[serverLeaves]
	packed     *snapshot
	cached     provider.Trust
	syncMu     sync.Mutex
	active     int
	mu         sync.Mutex
	cfg        Config
	id         string
	data       local
	tls        *Certificates
	stats      map[string]Metrics
	lastSync   time.Time
	web        *panel
	classRules atomic.Pointer[[]qos.Rule]
}

func random() (k Key)                  { rand.Read(k[:]); return }
func id(k Key) string                  { return hex.EncodeToString(k[:6]) }
func pub(k Key) Key                    { p, _ := ecdh.X25519().NewPrivateKey(k[:]); return Key(p.PublicKey().Bytes()) }
func signing(k Key) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(k[:]) }
func verifyKey(k Key) Key              { return Key(signing(k)[32:]) }
func passwordHash(password string, salt Key) Key {
	return Key(argon2.IDKey([]byte(password), salt[:], 3, 64*1024, 1, 32))
}
func now() int64 { return time.Now().Unix() }
func (n *Node) ObserveAdmission(s hub.AdmissionStats) {
	n.mu.Lock()
	defer n.mu.Unlock()
	m := n.stats[n.id]
	m.Admission = s
	n.stats[n.id] = m
}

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
	var main Key
	for _, m := range s.Members {
		if m.ID == s.Main {
			main = m.Key
		}
	}
	start := uint64(now() - 60)
	end := start + uint64(provider.DirectoryTTL/time.Second)
	if s.RootUntil != 0 {
		end = min(end, s.RootUntil)
	}
	if end <= uint64(now()) {
		return denied
	}
	d := xlink.Directory{Main: main, Serial: s.Serial + 1, SNI: s.SNI, Pool: s.Pool, CAHash: sha256.Sum256(s.TLSCA), Start: start, End: end}
	for _, m := range s.Members {
		if !s.checkName(m) {
			return denied
		}
		d.Nodes = append(d.Nodes, m.public())
	}
	s.Roster = nil
	if slices.ContainsFunc(s.Members, func(m Member) bool { return m.Disabled }) {
		b, e := d.Sign(signing(k))
		if e != nil {
			return e
		}
		s.Roster = b
		d.Nodes = nil
		for _, m := range s.Members {
			if !m.Disabled {
				d.Nodes = append(d.Nodes, m.public())
			}
		}
	}
	b, e := d.Sign(signing(k))
	if e != nil {
		return e
	}
	s.Signed, s.Serial = b, d.Serial
	return s.reindex()
}
func (s *Network) validate() error { return s.validateSnapshot(false) }
func (s *Network) validateSnapshot(local bool) error {
	if s.reindex() != nil {
		return denied
	}
	d, e := xlink.Verify(s.Signed, provider.Trust{Root: s.Root}, uint64(now()))
	list := d.Nodes
	if len(s.Roster) > 0 {
		roster, err := xlink.Verify(s.Roster, provider.Trust{Root: s.Root}, uint64(now()))
		if err != nil || roster.Serial != d.Serial || roster.Main != d.Main || roster.Start != d.Start || roster.End != d.End || roster.CAHash != d.CAHash || roster.Pool != d.Pool || !slices.Equal(roster.SNI, d.SNI) {
			return denied
		}
		list = roster.Nodes
	}
	j := 0
	for _, m := range s.Members {
		if !m.Disabled {
			if j >= len(d.Nodes) || m.public() != d.Nodes[j] {
				return denied
			}
			j++
		}
	}
	if j != len(d.Nodes) {
		return denied
	}
	if e != nil || s.Serial != d.Serial || d.Serial == 0 && (!local || len(s.Retiring) > 0) || !s.validRetiring() || !slices.Equal(s.SNI, d.SNI) || d.Pool != s.Pool || d.CAHash != sha256.Sum256(s.TLSCA) || len(list) != len(s.Members) || s.member(s.Manager) == nil || s.member(s.Main) == nil {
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
		names := s.tlsNames(&m)
		if d.Serial == 0 {
			names = s.SNI
		}
		if d.Serial != 0 && m.ID == s.Main && m.Key != d.Main || v.DisplayName != m.DisplayName || v.Country != m.Country {
			return denied
		}
		ca, err := (provider.Trust{Root: s.Root}).VerifyIssuer(m.Parent, uint64(now()))
		if err != nil || !s.checkBridge(m) || ca.Key != m.Issuer || ca.Name != s.Domain || !s.checkName(m) || v.Name != m.Name || v.Tunnel != m.Tunnel || v.IPv4 != m.IPv4 || v.IPv6 != m.IPv6 || m.verifyTLS(roots, names, local) != nil || v.Key != m.Key || v != m.public() || m.ID != id(v.Key) {
			return denied
		}
	}
	return nil
}
func (n *Node) root() (k Key, e error) {
	b, e := os.ReadFile(n.path("root.key"))
	if e != nil || len(b) != 32 || verifyKey(Key(b)) != n.data.Network.Root {
		b, e = os.ReadFile(n.path("root.next"))
		if e != nil || len(b) != 32 || verifyKey(Key(b)) != n.data.Network.Root {
			return k, signingError
		}
	}
	return Key(b), nil
}
func (n *Node) member() Member {
	var v4 [4]byte
	var v6 [16]byte
	if n.cfg.Internal4 != "" {
		v4 = netip.MustParseAddr(n.cfg.Internal4).As4()
	} else if ip := n.cfg.address(n.cfg.Hub).Addr(); ip.IsPrivate() || ip.IsLoopback() {
		v4 = ip.As4()
	}
	if n.cfg.Internal6 != "" {
		v6 = netip.MustParseAddr(n.cfg.Internal6).As16()
	}
	return Member{IPv4: v4, IPv6: v6, HasTunnel: n.cfg.TUN, ID: n.id, Key: pub(n.data.Private), Issuer: verifyKey(n.data.Issuer), TLSPublic: verifyKey(n.data.TLSPrivate), Address: n.cfg.address(n.cfg.Hub), Panel: n.cfg.address(n.cfg.HTTPS)}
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
	_, ok := s.index.devices[id(k)]
	return ok
}
func (s *Network) add(m Member, k Key, signer ...ed25519.PrivateKey) error {
	if !m.Address.Addr().Is4() || m.Panel.Addr() != m.Address.Addr() || m.Panel.Port() == 0 || len(s.Members) >= xlink.MaxNodes || m.ID != id(m.Key) || s.member(m.ID) != nil || s.reserved(m.Key) || s.reserved(m.Issuer) || m.Key == m.Issuer {
		return denied
	}
	var e error
	if m.Name == "" {
		m.Name, e = s.allocate("")
		if e != nil {
			return e
		}
	}
	m.Tunnel = [4]byte{}
	if m.HasTunnel {
		m.Tunnel = [4]byte{10, 77, 0, 1}
		if len(s.Members) > 0 {
			m.Tunnel = [4]byte{10, 76, 1, byte(len(s.Members))}
		}
	}
	e = s.provision(k, &m)
	if e != nil {
		return e
	}
	if e = s.issueTLS(k, &m, signer...); e != nil {
		return e
	}
	s.Members = append(s.Members, m)
	return s.sign(k)
}
func (n *Node) save(s Network) error {
	if err := s.reindex(); err != nil {
		return err
	}
	var leaves *serverLeaves
	if n.web != nil && len(s.SNI) > 0 && s.Domain != "" {
		var err error
		leaves, err = n.prepareTLS(&s)
		if err != nil {
			return err
		}
	}
	d := n.data
	d.Network = s
	b, e := json.Marshal(d)
	if e == nil {
		e = write(n.path("state.json"), b)
	}
	if e == nil {
		n.data = d
		n.promoteKey()
		rules := s.Traffic
		n.classRules.Store(&rules)
		if leaves != nil {
			n.leaves.Store(leaves)
		}
		n.packed = nil
		n.cached = provider.Trust{}
		n.crl = nil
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
	if len(s.Audit) < maxAudit {
		s.Audit = append(s.Audit, e)
	} else {
		s.Audit[s.Cursor] = e
		s.Cursor = (s.Cursor + 1) % maxAudit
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
	prior := n.data.Network.SNI[0]
	err := n.commit(actor, action, source, f)
	n.mu.Unlock()
	if err == nil && action != "Вход" && action != "Отказ во входе" {
		n.notify(prior)
	}
	return err
}
func (n *Node) commit(actor, action, source string, f func(*Network) error) error {
	if n.data.Network.Manager != n.id {
		return denied
	}
	s := n.data.Network.clone()
	if err := n.archive(s); err != nil {
		return err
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
	if err := c.configureEgress(); err != nil {
		return nil, err
	}
	if c.Domain != "" && (!provider.Domain(c.Domain) || len(c.Domain) > 246) {
		return nil, errors.New("неверный XNODE_DOMAIN")
	}
	for i, raw := range []string{c.Internal4, c.Internal6} {
		if raw == "" {
			continue
		}
		a, err := netip.ParseAddr(raw)
		if err != nil || a.Is4() != (i == 0) || a.Zone() != "" || a.IsMulticast() || a.IsUnspecified() || a.Is4In6() {
			return nil, errors.New("неверный адрес xdns")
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
	n := &Node{routes: newRouting(), traffic: map[string]usage{}, cfg: c, stats: map[string]Metrics{}, lastSync: time.Now()}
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
			names, err := initialNames(c, verifyKey(k))
			if err != nil {
				return nil, err
			}
			if _, err := os.Lstat(n.path("root.key")); !errors.Is(err, os.ErrNotExist) {
				return nil, errors.New("найден корень без состояния сети")
			}
			if e = write(n.path("root.key"), k[:]); e != nil {
				return nil, e
			}
			if c.Domain == "" {
				c.Domain = "local"
			}
			s = Network{RootUntil: provider.RootEnd(time.Now()), SNI: names, Pool: netip.MustParsePrefix("10.77.0.0/16"), Domain: c.Domain, Revision: 1, Root: verifyKey(k), Manager: n.id, Main: n.id, AuditKey: random()}
			if c.Pool != "" {
				s.Pool = netip.MustParsePrefix(c.Pool)
			}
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
	if s.reindex() != nil {
		return nil, denied
	}
	m := s.member(n.id)
	// В старом томе одиночной ноды все необходимые ключи есть локально.
	// Чужие ключи TLS для уже работающей группы здесь выпускать нельзя.
	legacyTLS := len(s.SNI) == 0
	if legacyTLS {
		old, err := xlink.Verify(s.Signed, provider.Trust{Root: s.Root}, uint64(now()))
		if err != nil || len(old.Nodes) != 1 || len(s.Members) != 1 || m == nil || s.Main != n.id || old.Nodes[0].Key != m.Key || old.Nodes[0].Addr != m.Address || old.Nodes[0].Name != m.Name || len(old.SNI) != 0 {
			return nil, denied
		}
		s.SNI, e = initialNames(c, s.Root)
		if e != nil {
			return nil, e
		}
		s.Pool = netip.MustParsePrefix("10.76.0.0/15")
		s.TLSCA = nil
	}
	upgrade := len(s.TLSCA) == 0
	if upgrade {
		if m == nil || len(s.Members) != 1 || s.Main != n.id {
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
	if s.Domain == "" {
		if len(s.Members) != 1 || m == nil || s.Main != n.id {
			return nil, errors.New("группе без домена требуется перевыпуск каталога на главной ноде")
		}
		root, err := n.root()
		if c.Domain == "" {
			c.Domain = "local"
		}
		if err != nil || s.assignDomain(root, c.Domain) != nil {
			return nil, denied
		}
		upgrade = true
	}
	if upgrade {
		root, err := n.root()
		if err != nil || s.reissue(root, s.SNI) != nil {
			return nil, denied
		}
	}
	if c.Pool != "" && c.Pool != s.Pool.String() {
		return nil, denied
	}
	if c.Domain != "" && c.Domain != s.Domain {
		return nil, errors.New("нельзя менять домен созданной сети")
	}
	if m == nil || s.validateSnapshot(true) != nil || m.Issuer != verifyKey(n.data.Issuer) || m.Address != n.member().Address || m.Panel != n.member().Panel || n.data.Password == (Key{}) {
		return nil, errors.New("состояние или адрес ноды не совпадает с подписанным списком")
	}
	// Сначала проверяем весь прежний снимок, включая ограничения издателей.
	// Реплика с XSN4 получает новые сертификаты при первом pull.
	if s.Serial == 0 && (n.id == s.Main || n.id == s.Manager) {
		s.SNI = (xlink.Directory{SNI: s.SNI}).WorkingNames(s.Root)
		names := s.SNI
		if strings.TrimSpace(c.SNI) != "" {
			names, e = initialNames(c, s.Root)
			if e != nil {
				return nil, e
			}
			if e = s.retire(names, 7); e != nil {
				return nil, e
			}
		}
		if n.id != s.Main {
			s.member(s.Main).ServerName = s.SNI[0]
		}
		if e = n.refreshTLS(s, names); e != nil {
			return nil, e
		}
		if n.id == s.Manager {
			s.Revision++
		}
		upgrade = true
	}
	if n.tls, e = certificates(c); e != nil {
		return nil, e
	}
	set, err := n.prepareTLS(s)
	if err != nil {
		return nil, err
	}
	n.leaves.Store(set)
	if s.RootUntil == 0 && s.Manager == n.id {
		s.RootUntil = provider.RootEnd(time.Now())
		s.Revision++
		upgrade = true
	}
	if upgrade {
		if e = n.save(*s); e != nil {
			return nil, e
		}
	}
	n.web = newPanel(n)
	rules := s.Traffic
	n.classRules.Store(&rules)
	return n, nil
}

func (n *Node) issue(g Grant, pin, source string) (string, error) {
	var link string
	e := n.change("администратор", "Выпуск приглашения · "+g.Label, source, func(s *Network) error {
		if len(s.Tokens) >= maxTokens || len(g.Nodes) > xlink.MaxNodes || g.Label == "" || len(g.Label) > 64 || !utf8.ValidString(g.Label) || strings.IndexFunc(g.Label, unicode.IsControl) >= 0 || g.Until <= now() || g.Until > now()+365*86400 || g.Limit < 1 || g.Limit > 32 || g.Rights > 31 {
			return denied
		}
		if s.Serial == 0 {
			return userError("Подождите синхронизации с главной нодой")
		}
		if g.SNI == "" {
			g.SNI = s.SNI[0]
		}
		if !slices.Contains(s.SNI, g.SNI) {
			return denied
		}
		kind := byte(invite.Bootstrap)
		switch g.Role {
		case "join":
			if err := (details{DisplayName: g.DisplayName, Country: g.Country}).validate(); err != nil {
				return err
			}
			g.DisplayName = strings.TrimSpace(g.DisplayName)
			name, e := s.allocate(g.NodeName)
			if e != nil {
				return e
			}
			g.NodeName = name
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
		if g.Full {
			if g.Rights&provider.Tun == 0 {
				return denied
			}
			g.Rights |= provider.DNS
		}
		if g.Exit != "" {
			if !g.Full || s.member(g.Exit) == nil || len(g.Nodes) > 0 && !slices.Contains(g.Nodes, g.Exit) {
				return denied
			}
			g.Nodes = []string{g.Exit}
		}
		if !s.validGrant(g) {
			return denied
		}
		raw := random()
		h := sha256.Sum256(raw[:])
		t := Token{ID: id(h), Digest: h, Grant: g}
		if s.token(t.ID) != nil || len(pin) > 128 {
			return denied
		}
		s.Tokens = append(s.Tokens, t)
		var e error
		main := s.member(s.Main)
		hash := n.tls.pin()
		target := invite.Target{Name: main.Name, Address: main.Panel, Token: raw, Root: s.Root, Pin: hash}
		if main.Disabled {
			// В приглашении остаётся имя из публичного каталога. Видимая
			// реплика передаст запрос управляющей по служебному xlink.
			target.Pin = Key{}
			for _, m := range s.Members {
				if v := n.stats[m.ID]; !m.Disabled && now()-v.Seen < 12 && v.PanelPin != (Key{}) {
					target.Name, target.Address, target.Pin = m.Name, m.Panel, v.PanelPin
					break
				}
			}
			if target.Pin == (Key{}) {
				return denied
			}
		} else if main.ID != n.id {
			b, err := meshRPC(*main, s.TLSCA, n.data.Private, n.trust(s), mainPin, nil)
			if err != nil || len(b) != 32 {
				return userError("Не удалось получить отпечаток HTTPS главного сервера. Проверьте связь с ним")
			}
			target.Pin = Key(b)
		}
		link, e = target.Link(kind, pin)
		return e
	})
	return link, e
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
	e := n.renewDevice(s, d, t)
	if e == nil {
		d.Egress = t.Full
	}
	return e
}
func (n *Node) register(raw, key Key, source string) ([]byte, error) {
	var out []byte
	h := sha256.Sum256(raw[:])
	e := n.change(id(h), "Регистрация устройства · "+id(key), source, func(s *Network) error {
		t, e := s.redeem(raw, false)
		if e != nil || s.Serial == 0 || s.reserved(key) {
			return denied
		}
		var flags byte
		if t.Full {
			flags |= 0x10
		}
		if t.Role == "config" {
			flags = 0x80
		} else {
			// Сохраняем номер слота до конца срока и тайм-аута сеанса.
			slot := len(s.Devices)
			if slot == s.capacity() {
				for i, old := range s.Devices {
					if grant := s.token(old.Token); grant != nil && grant.Until+300 < now() {
						slot = i
						break
					}
				}
				if slot == s.capacity() {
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
		i := 0
		for _, m := range s.Members {
			if m.Disabled {
				continue
			}
			if s.allows(t, m.ID) && (m.ID == n.id || now()-n.stats[m.ID].Seen < 12) {
				out = append([]byte("XSB3"), s.Root[:]...)
				out = append(out, flags|0x60, byte(len(t.Label)))
				out = append(out, t.Label...)
				out = append(out, byte(i), byte(max(0, slices.Index(s.SNI, t.SNI))))
				out = be.AppendUint16(out, uint16(len(s.TLSCA)))
				out = append(out, s.TLSCA...)
				out = append(out, s.Signed...)
				return nil
			}
			i++
		}
		return denied
	})
	return out, e
}
func issueParent(k, issuer Key, domain string, until uint64) ([]byte, error) {
	if until == 0 {
		until = ^uint64(0)
	}
	return (provider.Cert{Name: domain, Role: provider.Intermediate, Rights: 31, Key: issuer, Start: uint64(now() - 300), End: min(until, uint64(time.Now().Add(provider.IssuerTTL).Unix()))}).Sign(signing(k))
}
