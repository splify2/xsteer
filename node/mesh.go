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
	if e != nil || json.Unmarshal(raw, &s) != nil || s.Root != t.Root || s.validate() != nil || t.Name != "" && !s.containsTarget(t) {
		return Network{}, denied
	}
	return s, nil
}

func (s *Network) containsTarget(t invite.Target) bool {
	for _, m := range s.Members {
		if m.Name == t.Name && m.Panel == t.Address {
			return true
		}
	}
	return false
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
		m.Name, m.DisplayName, m.Country = t.NodeName, t.DisplayName, t.Country
		m.Disabled, m.Port, m.Load, m.LinkKbps, m.Override = false, 0, 0, 0, 0
		if s.Main != n.id {
			return n.delegate(s, m)
		}
		k, e := n.root()
		if e != nil {
			return e
		}
		return s.add(m, k, n.tlsSigner())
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
	s.Cursor = 0
	s.AuditKey = Key{}
	s.Revision = 0
	return json.Marshal(s)
}

func (n *Node) trust(s *Network) provider.Trust {
	if now() < n.renewAt && n.cached.Chain != nil && len(n.cached.Names) == len(s.Members) {
		return n.cached
	}
	m := s.member(n.id)
	parent := m.Parent
	cross := s.cross()
	if cross != nil {
		parent = m.Bridge
	}
	if len(parent) < provider.Size {
		return provider.Trust{}
	}
	t := provider.Trust{Root: s.Root, Names: s.index.names, Blocked: s.index.blocked}
	if cross != nil {
		t.Previous = s.Previous
		t.PreviousUntil = be.Uint64(cross[16:])
	}
	at := uint64(now())
	limit := be.Uint64(parent[16:])
	// Перезапуск, новый снимок каталога и изменение нагрузки не должны
	// сдвигать срок сертификата. На диске только открытая цепочка.
	path := n.path("hub.xsc")
	raw, _ := os.ReadFile(path)
	cert, err := t.Verify(raw, m.Key, true, 31, at)
	prefix := append(slices.Clone(cross), parent...)
	early := uint64(provider.HubRenew / time.Second)
	if err != nil || !bytes.HasPrefix(raw, prefix) || cert.End <= at+early && cert.End < limit {
		end := min(limit, at+uint64(provider.HubTTL/time.Second))
		start := max(be.Uint64(parent[8:]), at-300)
		leaf, e := (provider.Cert{Name: m.Name, Role: provider.Hub, Rights: 31, Key: m.Key, Start: start, End: end}).Issue(signing(n.data.Issuer), parent)
		if e != nil || end <= at {
			return provider.Trust{}
		}
		raw = append(slices.Clone(cross), leaf...)
		if err := write(path, raw); err != nil {
			log.Printf("не удалось сохранить открытую цепочку ноды: %v", err)
		}
		cert.End = end
	}
	t.Chain = raw
	n.renewAt = int64(cert.End)
	if cert.End < limit {
		n.renewAt -= int64(early)
	}
	v := n.stats[n.id]
	v.HubUntil = cert.End
	n.stats[n.id] = v
	n.cached = t
	return t
}
func (n *Node) Lookup(key Key, initial bool) (int, provider.Trust, uint16) {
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
	if initial && !d.Revoked && n.id == s.Main && t != nil && !t.Revoked && t.Until > now() && !s.allows(t, n.id) {
		return -1, trust, provider.Link
	}
	if d.Revoked || !s.allows(t, n.id) {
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
	if !x.Initial && x.Channel.Mode == 1 && f.Op == xlink.UpdateOp && len(p) == 0 {
		if b := n.update(key); len(b) > 0 && sendParts(x, b) == nil {
			x.Read()
		}
		return
	}
	if x.Channel.Mode != 1 || f.Op != 1 || len(p) != 0 {
		return
	}
	n.mu.Lock()
	s := &n.data.Network
	d := s.device(key)
	if d == nil || d.Revoked {
		n.mu.Unlock()
		return
	}
	t := s.token(d.Token)
	if t == nil || t.Revoked || t.Until <= now() || s.Main != n.id && !s.allows(t, n.id) {
		n.mu.Unlock()
		return
	}
	chain, address := d.Chain, s.prefix(d.Slot)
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
	signTLS
)

type heartbeat struct {
	Paths    []pathUpdate              `json:",omitempty"`
	Delivery map[string]xlink.Delivery `json:",omitempty"`
	WantCRL  bool
	Catalog  uint64
	Received []string `json:",omitempty"`
	Revision uint64
	Metrics  Metrics
}

func (n *Node) Directory() (provider.Trust, []byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.trust(&n.data.Network), n.data.Network.Signed
}

func (n *Node) Mesh(ctx context.Context, nc net.Conn, x *noise.Session, key Key, op byte, p []byte) {
	if x.Channel.Mode != noise.MeshMode || x.Channel.Peer.Role != provider.Hub {
		return
	}
	if op == routeOpen && len(p) == 0 {
		n.routeSession(ctx, nc, x, key, true)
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
			sendParts(x, reply)
		}
		return
	}
	if op == refresh || op == signMember || op == signTLS || op == signDirectory || op == rotateNetwork || op == replicate || op == mainPin || op == signDetails {
		n.mu.Lock()
		s := n.data.Network
		m := s.member(s.Manager)
		ok := m != nil && m.Key == key && s.Manager != n.id
		n.mu.Unlock()
		if !ok {
			return
		}
		if op == rotateNetwork {
			if len(p) != 8 || be.Uint64(p) != s.Revision {
				return
			}
			n.mu.Lock()
			if n.data.Network.Revision != s.Revision {
				n.mu.Unlock()
				return
			}
			r, e := n.stage(s)
			n.mu.Unlock()
			if e == nil {
				data, _ := json.Marshal(r)
				sendParts(x, data)
			}
			return
		}
		if op == signDirectory {
			n.signDirectory(x, s, p)
			return
		}
		if op == replicate {
			if n.receiveReplica(ctx, *m, s, p) == nil {
				x.Write(unchanged, 0, nil)
			}
			return
		}
		if op == mainPin && s.Main == n.id && len(p) == 0 {
			pin := n.tls.pin()
			sendParts(x, pin[:])
			return
		}
		if op == signDetails && s.Main == n.id {
			var d details
			s = s.clone()
			n.mu.Lock()
			k, err := n.root()
			n.mu.Unlock()
			if err == nil && json.Unmarshal(p, &d) == nil && s.setDetails(d) == nil && s.sign(k) == nil {
				reply, _ := json.Marshal(directoryReply{Signed: s.Signed, Roster: s.Roster})
				sendParts(x, reply)
			}
			return
		}
		if op == signTLS {
			if data := n.signTLSRequest(s, p); data != nil {
				sendParts(x, data)
			}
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
	if s.Manager == n.id && req.Catalog == s.Serial {
		for _, id := range req.Received {
			if i, ok := s.index.devices[id]; ok && s.activeDevice(i, m.ID) {
				n.receipt(&s.Devices[i], req.Catalog)
			}
		}
	}
	if s.Manager == n.id {
		for _, v := range req.Paths {
			n.receivePath(s, m.ID, v)
		}
		for id, v := range req.Delivery {
			if i, ok := s.index.devices[id]; ok && s.activeDevice(i, m.ID) && v.Valid() {
				n.recordDelivery(id, v)
			}
		}
	}
	req.Metrics.Seen = now()
	req.Metrics.HubUntil = x.Channel.Peer.End
	n.stats[m.ID] = req.Metrics.fresh(now())
	if req.Revision == s.Revision {
		if req.WantCRL && s.Manager == n.id {
			raw := n.revocations(s)
			n.mu.Unlock()
			if len(raw) > 0 {
				sendParts(x, raw)
			}
			return
		}
		n.mu.Unlock()
		x.Write(unchanged, 0, nil)
		return
	}
	if n.packed == nil {
		n.packed = &snapshot{}
	}
	packed, network := n.packed, *s
	if s.Manager == n.id {
		network.Revocations = n.revocations(s)
	}
	n.mu.Unlock()
	b, e := packed.encode(network)
	if e == nil {
		sendParts(x, b)
	}
}

func (n *Node) syncOnce(ctx context.Context) error {
	n.syncMu.Lock()
	defer n.syncMu.Unlock()
	n.mu.Lock()
	s := &n.data.Network
	if s.Manager == n.id {
		err := n.flushReceipts()
		n.mu.Unlock()
		return err
	}
	m := *s.member(s.Manager)
	if s.Serial == 0 {
		m.ServerName = (xlink.Directory{SNI: s.SNI}).WorkingNames(s.Root)[0]
	}
	req := heartbeat{WantCRL: len(n.crl) < 22 || be.Uint64(n.crl[4:])+60 <= uint64(now()), Revision: s.Revision, Metrics: n.stats[n.id].fresh(now())}
	req.Metrics.PanelPin = n.tls.pin()
	n.addReceipts(&req, s)
	n.addPaths(&req)
	// Измерения реплики нужны только в панели. Они не входят в снимок
	// сети и не должны вытеснять подтверждения каталога.
	for id, u := range n.traffic {
		if now()-u.measured > 6 || u.Delivery.Mode == "" {
			continue
		}
		if req.Delivery == nil {
			req.Delivery = make(map[string]xlink.Delivery)
		}
		req.Delivery[id] = u.Delivery
		if len(req.Delivery) >= 24 {
			break
		}
	}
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
	for len(b) > 8000 && len(req.Paths) > 1 {
		req.Paths = req.Paths[:len(req.Paths)-1]
		b, _ = json.Marshal(req)
	}
	for len(b) > 8000 && len(req.Delivery) > 0 {
		for id := range req.Delivery {
			delete(req.Delivery, id)
			break
		}
		b, _ = json.Marshal(req)
	}
	if len(b) > 8000 && len(req.Paths) > 0 {
		req.Paths = nil
		b, _ = json.Marshal(req)
	}
	if e = x.Write(pull, 0, b); e != nil {
		return e
	}
	data, e := readParts(x, maxSnapshot)
	if e != nil {
		return e
	}
	n.sentPaths(req.Paths)
	if len(data) >= 4 && string(data[:4]) == "XSR2" {
		n.mu.Lock()
		defer n.mu.Unlock()
		s = &n.data.Network
		if !req.WantCRL || s.Manager != m.ID || !validList(s, data) {
			return denied
		}
		n.crl = data
		n.lastSync = time.Now()
		return nil
	}
	var next Network
	if len(data) > 0 {
		next, e = unpack(data)
		if e != nil || next.validate() != nil {
			return denied
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	s = &n.data.Network
	if s.Manager != m.ID || s.Revision != req.Revision {
		return denied
	}
	if len(data) > 0 {
		if next.Pool != s.Pool || next.Domain != s.Domain || !bytes.Equal(next.TLSCA, s.TLSCA) || next.Serial < s.Serial || !s.acceptRoot(&next) || next.Revision <= s.Revision || next.member(n.id) == nil || next.member(n.id).Issuer != verifyKey(n.data.Issuer) {
			return denied
		}
		// В новом снимке уже может быть другой корень или издатель.
		// Старый кэш сжатого снимка может содержать устаревший XSR2.
		// Тогда запрашиваем свежий при следующей сверке.
		crl := next.Revocations
		next.Revocations = nil
		if e = n.save(next); e != nil {
			return e
		}
		if validList(&next, crl) {
			n.crl = crl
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
	s := n.data.Network.clone()
	if target == s.Manager || s.member(target) == nil || s.Manager == n.id || time.Since(n.lastSync) < time.Minute || s.Revision == 0 {
		return denied
	}
	if err := n.archive(s); err != nil {
		return err
	}
	s.Manager = target
	if target == n.id {
		s.Revision++
	} else {
		s.Revision = 0
	}
	s.record("администратор", "Аварийное назначение · "+target, source)
	return n.save(s)
}

func (n *Node) hubOptions() hub.Options {
	n.mu.Lock()
	defer n.mu.Unlock()
	c := &conf.Conf{Provider: true, GetCertificate: n.certificate, Trust: n.trust(&n.data.Network), ListenPort: n.cfg.Hub, ServiceDir: n.path("objects"), Transport: "auto", Addr: be.Uint32(n.data.Network.Pool.Addr().AsSlice()) + 1, AddrPlen: n.data.Network.Pool.Bits(), ResolverPort: max(n.cfg.Resolver, 0), LosslessPort: n.cfg.Lossless}
	c.DSCP = map[string]byte{"EF": 46, "AF41": 34}[n.cfg.DSCP]
	// Слот не переиспользуется, пока могут жить прежние сессии.
	if addr := n.data.Network.member(n.id).Tunnel; addr != [4]byte{} {
		c.Addr = be.Uint32(addr[:])
	}
	c.Peers = make([]conf.Peer, 0, n.data.Network.capacity())
	for i := range n.data.Network.capacity() {
		c.Peers = append(c.Peers, conf.Peer{Allowed: []conf.Allowed{{Net: n.data.Network.address(i), Mask: 0xffffffff, Plen: 32}}})
	}
	return hub.Options{SetupQueue: n.setupQueue, Conf: c, PeerCA: n.data.Network.TLSCA, Sec: &conf.Secrets{Priv: n.data.Private, HasPriv: true}, Device: tunName, NoTUN: n.cfg.Egress != "nat" && !n.cfg.TUN, Policy: n, Logf: n.hubLog()}
}
func server(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 45 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384, ErrorLog: log.New(io.Discard, "", 0)}
}

func (n *Node) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if n.cfg.Egress == "nat" {
		stop, err := installNAT(n.data.Network.Pool)
		if err != nil {
			return err
		}
		defer func() {
			if err := stop(); err != nil {
				log.Print("Проверьте таблицу inet xnode, правила FORWARD, DOCKER-USER и ip_forward")
			}
		}()
	}
	failures := make(chan error, 6)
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
	go n.renewTLS(ctx)
	go n.connectRouter(ctx)
	opt := n.hubOptions()
	if n.cfg.Resolver == builtinResolver {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return err
		}
		opt.Resolver = conn.LocalAddr().(*net.UDPAddr)
		done := make(chan struct{})
		go func() { defer close(done); failures <- newForwarder().serve(ctx, conn) }()
		defer func() { cancel(); conn.Close(); <-done }()
	}
	opt.ListenerFailed = func(e error) {
		select {
		case failures <- e:
		default:
		}
	}
	hubDone := make(chan struct{})
	go func() { defer close(hubDone); failures <- hub.Run(ctx, opt) }()
	defer func() { cancel(); <-hubDone }()
	go n.maintain(ctx)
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
	c := Config{Dir: dir, Resolver: builtinResolver, HTTPS: 443, Hub: 8443, HTTP: 80, Directory: "https://acme-v02.api.letsencrypt.org/directory"}
	if b, e := os.ReadFile(filepath.Join(dir, "config.json")); e == nil {
		if json.Unmarshal(b, &c) != nil {
			return c, errors.New("ошибка config.json")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return c, e
	}
	for name, v := range map[string]*string{"SNI": &c.SNI, "DSCP": &c.DSCP, "QUEUE": &c.Queue, "UPDATE_KEY": &c.UpdateKey, "EGRESS": &c.Egress, "POOL": &c.Pool, "IP": &c.IP, "DOMAIN": &c.Domain, "INTERNAL4": &c.Internal4, "INTERNAL6": &c.Internal6, "DIRECTORY": &c.Directory, "TOTP": &c.TOTP} {
		if b := os.Getenv("XNODE_" + name); b != "" {
			*v = b
		}
	}
	if b := os.Getenv("XNODE_BULK_PATHS"); b != "" {
		v, e := strconv.Atoi(b)
		if e != nil || v < 1 || v > 4 {
			return c, errors.New("XNODE_BULK_PATHS должен быть от 1 до 4")
		}
		c.BulkPaths = v
	}
	for name, v := range map[string]*int{"HTTP": &c.HTTP, "HTTPS": &c.HTTPS, "HUB": &c.Hub, "RESOLVER": &c.Resolver, "LOSSLESS": &c.Lossless} {
		if b := os.Getenv("XNODE_" + name); b != "" {
			if name == "RESOLVER" && b == "dot" {
				c.Resolver = builtinResolver
				continue
			}
			p, e := strconv.ParseUint(b, 10, 16)
			if e != nil {
				return c, fmt.Errorf("неверный порт %s", name)
			}
			*v = int(p)
		}
	}
	if c.Resolver < builtinResolver || c.Resolver > 65535 {
		return c, errors.New("неверный XNODE_RESOLVER")
	}
	return c, nil
}

// Уведомляем доступные узлы сразу после записи. Периодическое чтение
// подбирает изменения после разрыва связи. Сеть не держит блокировку журнала.
func (n *Node) notify(prior string) {
	n.mu.Lock()
	s := n.data.Network
	trust, priv := n.trust(&s), n.data.Private
	var online []Member
	for _, m := range s.Members {
		if m.ID != n.id && now()-n.stats[m.ID].Seen < 12 {
			m.ServerName = prior
			online = append(online, m)
		}
	}
	n.mu.Unlock()
	var wg sync.WaitGroup
	for _, m := range online {
		wg.Go(func() { meshRPC(m, s.TLSCA, priv, trust, refresh, nil) })
	}
	wg.Wait()
}
func dialMember(ctx context.Context, m Member, ca []byte, timeout time.Duration) (net.Conn, error) {
	if !xlink.ValidSNI([]string{m.ServerName}) {
		return nil, denied
	}
	carrier, err := transport.NewClientWithCA(m.ServerName, "", ca)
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
	return readParts(x, 2<<20)
}

// Главная нода подписывает членство по запросу управляющей. Ключ корня остаётся у неё.
type delegation struct {
	Roster []byte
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
		if current.Name != m.Name || current.Key != m.Key || current.Panel != m.Panel || current.Address != m.Address || s.replaceIssuer(k, m.Issuer) != nil {
			return
		}
	} else if s.add(m, k, n.tlsSigner()) != nil {
		return
	}
	answer, _ := json.Marshal(delegation{s.Roster, *s.member(m.ID), s.Signed})
	sendParts(x, answer)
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
	s.Signed, s.Roster = d.Signed, d.Roster
	s.Serial++
	return s.validate()
}

func (n *Node) Track(slot int) func() {
	n.load(slot, 1)
	return func() { n.load(slot, -1) }
}
func (n *Node) load(slot, delta int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.active += delta
	n.routes.local[slot] += delta
	if n.routes.local[slot] == 0 {
		delete(n.routes.local, slot)
		if slot >= 0 && slot < len(n.data.Network.Devices) {
			if p := n.paths[n.data.Network.Devices[slot].ID]; p != nil && p.Exit == n.id {
				p.At = 0
				p.detector = xlink.Detector{}
			}
		}
	}
	select {
	case n.routes.update <- struct{}{}:
	default:
	}
	m := n.stats[n.id]
	m.Connections = n.active
	m.Load = min(100, (100*n.active+n.data.Network.capacity()-1)/n.data.Network.capacity())
	n.stats[n.id] = m.fresh(now())
}

// Отчёт xlink имеет ту же раскладку, что xp_encode в steer. Решение
// о замедлении принимает отправитель. Хаб проверяет перегрузку и хранит историю отдельно для устройства.
func (n *Node) Observe(key Key, r xlink.Report, serial uint64) []byte {
	n.mu.Lock()
	defer n.mu.Unlock()
	s := &n.data.Network
	d := s.device(key)
	if d == nil || d.Revoked || !s.allows(s.token(d.Token), n.id) || s.token(d.Token).Rights&provider.Link == 0 {
		return nil
	}
	n.receipt(d, serial)
	n.recordReport(d.ID, r)
	// Снимок неизменяем. Передаём очередную часть на каждом отчёте
	// до получения номера принятой версии, без повторной подписи.
	if serial < s.Serial {
		return s.Signed
	}
	return nil
}

func (n *Node) deviceLink(x *noise.Session, key Key, op byte, channel uint32, p []byte) {
	n.mu.Lock()
	s := &n.data.Network
	d := s.device(key)
	if d == nil || d.Revoked || !s.allows(s.token(d.Token), n.id) || s.token(d.Token).Rights&provider.Link == 0 {
		n.mu.Unlock()
		return
	}
	var out []byte
	var reply byte
	switch {
	case op == xlink.PingOp && channel != 0 && len(p) == 0:
		reply = xlink.PingOp
	case op == 5 && channel == 0 && len(p) == 0:
		reply = 6
		// Клиентский ответ 6 старого формата допускает не более 64 ключей.
		// Никогда не выдаём неполный набор за полный.
		if len(s.index.blocked) > 64 {
			n.mu.Unlock()
			return
		}
		for k := range s.index.blocked {
			out = append(out, k[:]...)
		}
	case op == 7 && channel != 0:
		reply = 8
		r, serial, ok := xlink.DecodeReport(p)
		if !ok {
			n.mu.Unlock()
			return
		}
		n.receipt(d, serial)
		n.recordReport(d.ID, r)
		out = append(make([]byte, 72), xlink.Fragment(s.Signed, channel-1)...)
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
	if s.cross() != nil {
		return denied
	}
	parent, e := issueParent(k, issuer, s.Domain, s.RootUntil)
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

// hubLog — журнал хаба. По умолчанию выключен: в нём события каждого соединения.
// XNODE_HUBLOG=1 включает его для разбора обрывов; адреса скрываются conf.LogText (режим провайдера).
func (n *Node) hubLog() func(string, ...any) {
	if os.Getenv("XNODE_HUBLOG") != "1" {
		return func(string, ...any) {}
	}
	return func(f string, a ...any) { log.Printf("хаб: "+f, a...) }
}
