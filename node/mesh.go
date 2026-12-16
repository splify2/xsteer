package node

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/splify2/xsteer/bootstrap"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/hub"
	"github.com/splify2/xsteer/invite"
	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/transport"
	"github.com/splify2/xsteer/xlink"
)

// Ранее выданные ссылки ведут на прежнюю управляющую. Она передаёт
// запрос по защищённому xlink без локального расходования приглашения.
func (n *Node) bootstrapRequest(join bool, b []byte, source string) ([]byte, error) {
	n.mu.Lock()
	s := n.data.Network
	if s.Manager == n.id {
		n.mu.Unlock()
		return n.redeemRequest(join, b, source)
	}
	m := *s.member(s.Manager)
	trust, priv := n.trust(&s), n.data.Private
	n.mu.Unlock()
	addr, e := netip.ParseAddr(source)
	if e != nil {
		return nil, denied
	}
	ip := addr.As16()
	msg := append([]byte{0}, ip[:]...)
	if join {
		msg[0] = 1
	}
	return meshRPC(m, s.TLSCA, priv, trust, forward, append(msg, b...))
}

func (n *Node) redeemRequest(join bool, b []byte, source string) ([]byte, error) {
	if len(b) < 33 || len(b) > 2048 {
		return nil, denied
	}
	if join {
		return n.admit(Key(b), b[32:], source)
	}
	if len(b) != 64 {
		return nil, denied
	}
	return n.register(Key(b), Key(b[32:]), source)
}

func (n *Node) join(link, pin string) (s Network, e error) {
	kind, b, e := invite.Open(link, pin)
	if e != nil || kind != invite.Join {
		return s, denied
	}
	t, e := invite.ParseTarget(b)
	if e != nil {
		return s, e
	}
	req, _ := json.Marshal(n.member())
	raw, e := bootstrap.Post(context.Background(), t, "/v2/join", req, nil)
	if e != nil || json.Unmarshal(raw, &s) != nil || s.Root != t.Root || s.validate() != nil {
		return Network{}, denied
	}
	if t.Name != "" {
		ok := false
		for _, m := range s.Members {
			if m.Name == t.Name {
				ok = true
			}
		}
		if !ok {
			return Network{}, denied
		}
	}
	return s, nil
}

func (n *Node) admit(raw Key, b []byte, source string) ([]byte, error) {
	var m Member
	if json.Unmarshal(b, &m) != nil || !m.Address.Addr().Is4() || m.Panel.Addr() != m.Address.Addr() || m.Panel.Port() == 0 || m.Address.Port() == 0 {
		return nil, denied
	}
	e := n.change("приглашение ноды", "Добавлена нода · "+m.ID, source, func(s *Network) error {
		t, e := s.redeem(raw, true)
		if e != nil {
			return e
		}
		m.Name = t.NodeLabel + "." + s.Domain + ".xst"
		if s.Main != n.id {
			return n.delegate(s, m)
		}
		k, e := n.root()
		if e != nil {
			return e
		}
		return s.add(m, k)
	})
	if e != nil {
		return nil, e
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.data.Network
	// Полный снимок передаётся только после подтверждения ключа хаба в xlink.
	s.Devices = nil
	s.Tokens = nil
	s.Audit = nil
	s.AuditHead = 0
	s.AuditKey = Key{}
	s.Revision = 0
	return json.Marshal(s)
}

func (n *Node) trust(s *Network) provider.Trust {
	if n.cached != nil && s.Revision == n.data.Network.Revision {
		return *n.cached
	}
	m := s.member(n.id)
	leaf, e := (provider.Cert{Role: provider.Hub, Name: m.Name, Rights: 31, Key: m.Key, Start: be.Uint64(m.Parent[8:]), End: be.Uint64(m.Parent[16:])}).Issue(signing(n.data.Issuer), m.Parent)
	if e != nil {
		return provider.Trust{}
	}
	t := provider.Trust{Root: s.Root, Chain: leaf, Names: map[Key]string{}, NamesUntil: be.Uint64(s.Signed[12:])}
	for _, m := range s.Members {
		t.Names[m.Key] = m.Name
	}
	t.RevokedDevices = s.index.revoked
	if s.Revision == n.data.Network.Revision {
		n.cached = &t
	}
	return t
}
func (n *Node) Lookup(key Key) (int, provider.Trust, uint16) {
	n.mu.Lock()
	defer n.mu.Unlock()
	s := &n.data.Network
	trust := n.trust(s)
	if m := s.member(id(key)); m != nil && m.Key == key {
		return -1, trust, provider.Link
	}
	d := s.device(key)
	if d == nil {
		return -1, trust, provider.Down
	}
	t := s.token(d.Token)
	if d.Revoked || !t.allows(n.id) {
		return -1, trust, 0
	}
	if len(d.Chain) == 0 {
		return -1, trust, provider.Link
	}
	return d.Slot, trust, t.Rights | provider.Link
}
func (n *Node) Link(x *noise.Session, key Key) {
	f, p, e := x.Read()
	if e != nil {
		return
	}
	if x.Channel.Mode == 0 {
		n.deviceLink(x, key, f.Op, f.ID, p)
		return
	}
	if f.ID != 0 {
		return
	}
	if x.Channel.Mode != 1 || f.Op != 1 || len(p) != 0 {
		return
	}
	n.mu.Lock()
	s := &n.data.Network
	d := s.device(key)
	if d == nil || d.Revoked || !s.token(d.Token).allows(n.id) {
		n.mu.Unlock()
		return
	}
	chain, address := d.Chain, d.address()
	n.mu.Unlock()
	if len(chain) == 0 {
		e = x.Write(2, 0, nil)
	} else {
		b := be.AppendUint16(nil, uint16(len(chain)))
		b = append(b, chain...)
		e = x.Write(3, 0, append(b, address...))
	}
	if e == nil {
		x.Read()
	}
}

const (
	pull = 32 + iota
	part
	finish
	unchanged
	refresh
	signMember
	forward
)

type heartbeat struct {
	Revision uint64
	Metrics  Metrics
}

func (n *Node) Directory() (provider.Trust, []byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.trust(&n.data.Network), n.data.Network.Signed
}

func (n *Node) Mesh(x *noise.Session, key Key, op byte, p []byte) {
	if x.Channel.Mode != noise.MeshMode || x.Channel.Peer.Role != provider.Hub {
		return
	}
	if op == forward {
		if len(p) < 50 || len(p) > 2065 || p[0] > 1 {
			return
		}
		n.mu.Lock()
		s := n.data.Network
		m := s.member(id(key))
		allowed := s.Manager == n.id && m != nil && m.Key == key && m.ID != n.id
		n.mu.Unlock()
		if !allowed {
			return
		}
		source := netip.AddrFrom16([16]byte(p[1:])).Unmap().String()
		if reply, err := n.redeemRequest(p[0] == 1, p[17:], source); err == nil {
			sendParts(x, unchanged, reply)
		}
		return
	}
	if op == refresh || op == signMember {
		n.mu.Lock()
		s := n.data.Network
		m := s.member(s.Manager)
		ok := m != nil && m.Key == key && s.Manager != n.id
		n.mu.Unlock()
		if !ok {
			return
		}
		if op == signMember {
			n.signMember(x, s, p)
			return
		}
		if len(p) == 0 && n.syncOnce(context.Background()) == nil {
			x.Write(unchanged, 0, nil)
		}
		return
	}
	var req heartbeat
	if op != pull || json.Unmarshal(p, &req) != nil {
		return
	}
	n.mu.Lock()
	s := &n.data.Network
	m := s.member(id(key))
	if m == nil || m.Key != key {
		n.mu.Unlock()
		return
	}
	req.Metrics.Seen = now()
	n.stats[m.ID] = req.Metrics
	if req.Revision == s.Revision {
		n.mu.Unlock()
		x.Write(unchanged, 0, nil)
		return
	}
	if n.snapshot == nil {
		n.snapshot = &snapshot{}
	}
	cache, state, b := n.snapshot, *s, n.delta
	n.mu.Unlock()
	if req.Revision+1 != state.Revision || len(b) == 0 {
		var e error
		b, e = cache.encode(state)
		if e != nil {
			return
		}
	}
	sendParts(x, finish, b)
}
func sendParts(x *noise.Session, last byte, b []byte) {
	for len(b) > 8000 {
		if x.Write(part, 0, b[:8000]) != nil {
			return
		}
		b = b[8000:]
	}
	x.Write(last, 0, b)
}

func (n *Node) syncOnce(ctx context.Context) error {
	n.syncMu.Lock()
	defer n.syncMu.Unlock()
	n.mu.Lock()
	s := &n.data.Network
	if s.Manager == n.id {
		n.mu.Unlock()
		return nil
	}
	m := *s.member(s.Manager)
	req := heartbeat{Revision: s.Revision, Metrics: n.stats[n.id]}
	trust, priv, ca := n.trust(s), n.data.Private, s.TLSCA
	n.mu.Unlock()
	start := time.Now()
	nc, e := dialMember(ctx, m, ca, 3*time.Second)
	if e != nil {
		return e
	}
	defer nc.Close()
	x, e := noise.Connect(nc, priv, m.Key, "", trust, noise.Channel{Mode: noise.Mesh, Mask: provider.Link})
	if e != nil {
		return e
	}
	defer x.Close()
	nc.SetDeadline(time.Now().Add(90 * time.Second))
	b, _ := json.Marshal(req)
	if e = x.Write(pull, 0, b); e != nil {
		return e
	}
	var data []byte
	for {
		f, p, e := x.Read()
		if e != nil || f.ID != 0 || len(data)+len(p) > maxCompressed || f.Op == part && len(p) != 8000 {
			return denied
		}
		if f.Op == unchanged && len(data) == 0 && len(p) == 0 {
			break
		}
		if f.Op != part && f.Op != finish {
			return denied
		}
		data = append(data, p...)
		if f.Op == finish {
			break
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	s = &n.data.Network
	if s.Manager != m.ID || s.Revision != req.Revision {
		return denied
	}
	if len(data) > 0 {
		next, err := decodeSnapshot(*s, data)
		// XSD3 описывает только событие, токен и устройство. Все поля
		// членства взяты из уже проверенного локального снимка.
		incremental := bytes.HasPrefix(data, []byte("XSD3"))
		if err != nil || next.Domain != s.Domain || !incremental && next.validate() != nil || !bytes.Equal(next.TLSCA, s.TLSCA) || next.Root != s.Root || next.Revision <= s.Revision || next.member(n.id) == nil || next.member(n.id).Issuer != verifyKey(n.data.Issuer) {
			return denied
		}
		if e = n.persist(next, incremental); e != nil {
			return e
		}
	}
	n.lastSync = time.Now()
	stats := n.stats[n.id]
	stats.SyncRTT = int(time.Since(start).Microseconds())
	n.stats[n.id] = stats
	n.stats[m.ID] = Metrics{Seen: now(), SyncRTT: stats.SyncRTT}
	return nil
}

// Ручное аварийное назначение допустимо только после изоляции старой ноды оператором.
func (n *Node) promote(target, source string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.data.Network
	if target == s.Manager || s.member(target) == nil || s.Manager == n.id || time.Since(n.lastSync) < time.Minute || s.Revision == 0 {
		return denied
	}
	s.Manager = target
	if target == n.id {
		s.Revision++
	} else {
		s.Revision = 0
	}
	s.Audit = slices.Clone(s.Audit)
	s.record("администратор", "Аварийное назначение · "+target, source)
	return n.save(s)
}

func (n *Node) hubOptions() hub.Options {
	n.mu.Lock()
	defer n.mu.Unlock()
	c := &conf.Conf{Provider: true, TLSCertFile: n.path("hub.pem"), TLSKeyFile: n.path("hub.pem"), Trust: n.trust(&n.data.Network), ListenPort: n.cfg.Hub, ServiceDir: n.path("objects"), Transport: "auto", Addr: be.Uint32(n.data.Network.member(n.id).Tunnel.AsSlice()), AddrPlen: 14, ResolverPort: n.cfg.Resolver, LosslessPort: n.cfg.Lossless}
	// Слот не переиспользуется, пока могут жить прежние сессии.
	c.Peers = make([]conf.Peer, conf.DeviceMax)
	allowed := make([]conf.Allowed, len(c.Peers))
	for i := range c.Peers {
		allowed[i] = conf.Allowed{Net: 0x0a4d0002 + uint32(i), Mask: 0xffffffff, Plen: 32}
		c.Peers[i].Allowed = allowed[i : i+1 : i+1]
	}
	return hub.Options{Conf: c, PeerCA: n.data.Network.TLSCA, Sec: &conf.Secrets{Priv: n.data.Private, HasPriv: true}, NoTUN: !n.cfg.TUN, Policy: n, Logf: func(string, ...any) {}}
}
func server(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 45 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384, ErrorLog: log.New(io.Discard, "", 0)}
}

func (n *Node) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	failures := make(chan error, 4)
	https := server(n.web)
	https.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: n.tls.get}
	listen, e := net.Listen("tcp", ":"+strconv.Itoa(n.cfg.HTTPS))
	if e != nil {
		return e
	}
	defer https.Close()
	go func() { failures <- https.ServeTLS(listen, "", "") }()
	if n.cfg.Directory != "off" {
		h := server(n.tls)
		defer h.Close()
		httpListen, e := net.Listen("tcp", ":"+strconv.Itoa(n.cfg.HTTP))
		if e != nil {
			log.Print("Порт HTTP-01 занят, проверьте настройки ACME")
		} else {
			go func() { failures <- h.Serve(httpListen) }()
		}
		go n.tls.renew(ctx)
	}
	opt := n.hubOptions()
	opt.ListenerFailed = func(e error) {
		select {
		case failures <- e:
		default:
		}
	}
	go func() { failures <- hub.Run(ctx, opt) }()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	go func() {
		for {
			n.syncOnce(ctx)
			select {
			case <-ticker.C:
			case <-ctx.Done():
				return
			}
		}
	}()
	if pin := n.tls.pin(); pin != (Key{}) {
		log.Printf("Отпечаток резервного сертификата SHA-256 %x", pin[:])
	}
	log.Print("Запущены хаб, bootstrap и панель")
	select {
	case <-ctx.Done():
		return nil
	case e := <-failures:
		return e
	}
}
func LoadConfig(dir string) (Config, error) {
	c := Config{Dir: dir, HTTPS: 443, Hub: 8443, HTTP: 80, Directory: "https://acme-v02.api.letsencrypt.org/directory"}
	if b, e := os.ReadFile(filepath.Join(dir, "config.json")); e == nil {
		if json.Unmarshal(b, &c) != nil {
			return c, errors.New("ошибка config.json")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return c, e
	}
	for name, v := range map[string]*string{"IP": &c.IP, "DOMAIN": &c.Domain, "DIRECTORY": &c.Directory, "TOTP": &c.TOTP} {
		if b := os.Getenv("XNODE_" + name); b != "" {
			*v = b
		}
	}
	for name, v := range map[string]*int{"HTTP": &c.HTTP, "HTTPS": &c.HTTPS, "HUB": &c.Hub, "RESOLVER": &c.Resolver, "LOSSLESS": &c.Lossless} {
		if b := os.Getenv("XNODE_" + name); b != "" {
			p, e := strconv.ParseUint(b, 10, 16)
			if e != nil {
				return c, fmt.Errorf("неверный порт %s", name)
			}
			*v = int(p)
		}
	}
	return c, nil
}

// Уведомляем доступные узлы сразу после записи. Периодическое чтение
// подбирает изменения после разрыва связи. Сеть не держит блокировку журнала.
func (n *Node) notify() {
	n.mu.Lock()
	s := n.data.Network
	trust, priv := n.trust(&s), n.data.Private
	var online []Member
	for _, m := range s.Members {
		if m.ID != n.id && now()-n.stats[m.ID].Seen < 12 {
			online = append(online, m)
		}
	}
	n.mu.Unlock()
	var wg sync.WaitGroup
	slots := make(chan struct{}, 16)
	for _, m := range online {
		slots <- struct{}{}
		wg.Go(func() { defer func() { <-slots }(); meshRPC(m, s.TLSCA, priv, trust, refresh, nil) })
	}
	wg.Wait()
}
func dialMember(ctx context.Context, m Member, ca []byte, timeout time.Duration) (net.Conn, error) {
	carrier, err := transport.NewClientWithCA(m.Address.Addr().String(), "", ca)
	if err != nil {
		return nil, err
	}
	return carrier.DialTCP(ctx, &net.Dialer{Timeout: timeout}, m.Address.String())
}
func meshRPC(m Member, ca []byte, priv Key, trust provider.Trust, op byte, msg []byte) ([]byte, error) {
	nc, e := dialMember(context.Background(), m, ca, 2*time.Second)
	if e != nil {
		return nil, e
	}
	defer nc.Close()
	timer := time.AfterFunc(5*time.Second, func() { nc.Close() })
	defer timer.Stop()
	x, e := noise.Connect(nc, priv, m.Key, "", trust, noise.Channel{Mode: noise.Mesh, Mask: provider.Link})
	if e != nil {
		return nil, e
	}
	defer x.Close()
	if e = x.Write(op, 0, msg); e != nil {
		return nil, e
	}
	var out []byte
	for {
		f, b, e := x.Read()
		if e != nil || f.ID != 0 || len(out)+len(b) > 2<<20 {
			return nil, denied
		}
		out = append(out, b...)
		if f.Op == unchanged {
			return out, nil
		}
		if f.Op != part || len(b) != 8000 {
			return nil, denied
		}
	}
}

// Главная нода подписывает членство по запросу управляющей. Ключ корня остаётся у неё.
type delegation struct {
	Member Member
	Signed []byte
}

func (n *Node) signMember(x *noise.Session, s Network, b []byte) {
	var m Member
	if n.id != s.Main || json.Unmarshal(b, &m) != nil || !m.Address.Addr().Is4() || m.Panel.Addr() != m.Address.Addr() {
		return
	}
	n.mu.Lock()
	k, e := n.root()
	n.mu.Unlock()
	if e != nil {
		return
	}
	s.Members = slices.Clone(s.Members)
	if m.ID == s.Manager {
		current := s.member(m.ID)
		if current.Key != m.Key || current.Panel != m.Panel || current.Address != m.Address || s.replaceIssuer(k, m.Issuer) != nil {
			return
		}
	} else if s.add(m, k) != nil {
		return
	}
	answer, _ := json.Marshal(delegation{*s.member(m.ID), s.Signed})
	sendParts(x, unchanged, answer)
}
func (n *Node) delegate(s *Network, m Member) error {
	req, _ := json.Marshal(m)
	b, e := meshRPC(*s.member(s.Main), s.TLSCA, n.data.Private, n.trust(s), signMember, req)
	var d delegation
	if e != nil || json.Unmarshal(b, &d) != nil || d.Member.Name != m.Name || d.Member.Key != m.Key || d.Member.Issuer != m.Issuer || d.Member.Panel != m.Panel || d.Member.Address != m.Address {
		return denied
	}
	if m.ID == s.Manager {
		*s.member(s.Manager) = d.Member
	} else {
		s.Members = append(s.Members, d.Member)
	}
	s.Signed = d.Signed
	return s.validate()
}

func (n *Node) Track() func() {
	n.load(1)
	return func() { n.load(-1) }
}
func (n *Node) load(delta int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.active += delta
	m := n.stats[n.id]
	m.Load = min(100, 100*n.active/conf.DeviceMax)
	n.stats[n.id] = m
}

// Отчёт xlink имеет ту же раскладку, что xp_encode в steer. Решение
// о замедлении принимает отправитель. Хаб показывает последний замер.
func (n *Node) Observe(key Key, r xlink.Report) {
	n.mu.Lock()
	defer n.mu.Unlock()
	s := &n.data.Network
	d := s.device(key)
	if d == nil || d.Revoked || !s.token(d.Token).allows(n.id) || s.token(d.Token).Rights&provider.Link == 0 {
		return
	}
	n.recordReport(r)
}

func (n *Node) recordReport(r xlink.Report) {
	m := n.stats[n.id]
	m.Measured = now()
	m.Rate, m.RTT, m.Loss = int(r.Rate), int(r.RTT), int(r.Loss)
	m.Slow, m.Confidence = int(r.Class), int(r.Confidence)
	n.stats[n.id] = m
}

func (n *Node) deviceLink(x *noise.Session, key Key, op byte, channel uint32, p []byte) {
	n.mu.Lock()
	s := &n.data.Network
	d := s.device(key)
	if d == nil || d.Revoked || !s.token(d.Token).allows(n.id) || s.token(d.Token).Rights&provider.Link == 0 {
		n.mu.Unlock()
		return
	}
	var out []byte
	var reply byte
	switch {
	case op == 5 && channel == 0 && len(p) == 0:
		reply = 6
		for k := range s.index.revoked {
			out = append(out, k[:]...)
		}
	case op == 7 && channel != 0 && len(p) == 72 && be.Uint32(p[40:]) <= 3 && be.Uint32(p[44:]) <= 100 && be.Uint32(p[32:]) <= 1000:
		reply = 8
		r, ok := xlink.Decode(p)
		if !ok {
			n.mu.Unlock()
			return
		}
		n.recordReport(r)
		out = append(make([]byte, 72), xlink.Part(s.Signed, channel)...)
	default:
		n.mu.Unlock()
		return
	}
	n.mu.Unlock()
	if x.Write(reply, channel, out) == nil {
		x.Read()
	}
}

// Заменяем только издателя действующей управляющей ноды. Секрет
// нового издателя не покидает её даже при удалённой подписи.
func (s *Network) replaceIssuer(k, issuer Key) error {
	if s.reserved(issuer) {
		return denied
	}
	parent, e := issueParent(k, issuer, s.Domain)
	if e != nil {
		return e
	}
	m := s.member(s.Manager)
	m.Issuer, m.Parent = issuer, parent
	return s.sign(k)
}
func (n *Node) rotate(s *Network) error {
	next := random()
	m := *s.member(n.id)
	m.Issuer = verifyKey(next)
	if s.Main == n.id {
		k, e := n.root()
		if e != nil {
			return e
		}
		if e = s.replaceIssuer(k, m.Issuer); e != nil {
			return e
		}
	} else {
		if e := n.delegate(s, m); e != nil {
			return e
		}
	}
	n.data.Issuer = next
	return nil
}
