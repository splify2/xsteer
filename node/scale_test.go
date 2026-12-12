package node

import (
	"bytes"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/splify2/xsteer/bootstrap"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/invite"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/route"
	"github.com/splify2/xsteer/xlink"
)

func TestNamesAndRing(t *testing.T) {
	cfg := config(t)
	cfg.Domain = "example"
	n, e := Open(cfg, "", "")
	if e != nil {
		t.Fatal(e)
	}
	g := grant()
	g.Role = "join"
	for _, tc := range []struct{ label, want string }{{"", "ab"}, {"space-3", "space-3"}, {"", "ac"}} {
		g.NodeLabel = tc.label
		link, err := n.issue(g, "", "")
		if err != nil {
			t.Fatal(err)
		}
		_, raw, err := invite.Open(link, "")
		target, e := invite.ParseTarget(raw)
		s := n.data.Network
		if e != nil || err != nil || target.Name != "aa.example.xst" || s.Tokens[len(s.Tokens)-1].NodeLabel != tc.want {
			t.Fatal(tc)
		}
	}
	for _, bad := range []string{"aa", "ab", "space-3", "bad-", "z.z", "Л"} {
		g.NodeLabel = bad
		if _, e = n.issue(g, "", ""); e == nil {
			t.Fatal(bad)
		}
	}
	cfg.Domain = "other"
	if _, e = Open(cfg, "", ""); e == nil {
		t.Fatal("смена зоны")
	}
	old := &n.data.Network
	old.Audit = make([]Event, maxAudit)
	old.Audit[0] = Event{Actor: "первый"}
	old.Revision = maxAudit
	next := old.clone()
	next.record("последний", "тест", "192.0.2.1")
	next.Revision++
	if e = n.archive(next); e != nil {
		t.Fatal(e)
	}
	b, err := os.ReadFile(n.path("audit-00000001.jsonl"))
	if err != nil || !bytes.Contains(b, []byte("первый")) || next.recent(0, 1)[0].Actor != "последний" || next.AuditHead != 1 {
		t.Fatal(err)
	}
	diff := difference(old, &next)
	got, e := decodeSnapshot(*old, diff)
	if e != nil || got.Revision != next.Revision || got.AuditHead != 1 || got.source(got.Audit[0]) != "192.0.2.1" {
		t.Fatal(e)
	}
	if _, e = decodeSnapshot(next, diff); e == nil {
		t.Fatal("повтор дельты")
	}
}

func TestScale(t *testing.T) {
	if os.Getenv("XNODE_SCALE") != "1" {
		t.Skip("XNODE_SCALE=1 для полного стенда")
	}
	a, err := Open(config(t), "", "")
	if err != nil {
		t.Fatal(err)
	}
	start(t, a)
	g := grant()
	g.Role = "join"
	link, err := a.issue(g, "", "")
	if err != nil {
		t.Fatal(err)
	}
	b, err := Open(config(t), link, "")
	if err != nil {
		t.Fatal(err)
	}
	root, err := a.root()
	if err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	s := a.data.Network.clone()
	a.mu.Unlock()
	fillNodes(t, &s, root)
	for len(s.Tokens) < maxTokens {
		k := random()
		s.Tokens = append(s.Tokens, Token{ID: id(k), Grant: grant(), Digest: k})
	}
	if err = s.reindex(); err != nil {
		t.Fatal(err)
	}
	sk := signing(a.data.Issuer)
	for i := range conf.DeviceMax {
		k := random()
		idx := 1 + i%(maxTokens-1)
		tok := &s.Tokens[idx]
		tok.Limit = 8
		tok.Used++
		c := provider.Cert{Role: provider.Device, Rights: 3, Start: uint64(now()), End: uint64(tok.Until), Key: k}
		chain, e := c.Issue(sk, s.Members[0].Parent)
		if e != nil {
			t.Fatal(e)
		}
		s.Devices = append(s.Devices, Device{ID: id(k), Token: tok.ID, Key: k, Slot: i, Chain: chain})
	}
	for len(s.Audit) < maxAudit {
		s.record("администратор", "Регистрация устройства", "192.0.2.1")
	}
	s.Revision = maxAudit
	a.mu.Lock()
	err = a.save(s)
	a.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	slot, _, rights := a.Lookup(s.Devices[conf.DeviceMax-1].Key)
	rt := route.NewRouter(a.hubOptions().Conf.Peers)
	if slot != 65535 || rights == 0 || rt.Lookup(0x0a4d0002+65535, nil) != slot {
		t.Fatal("последний слот", slot)
	}
	var times []time.Duration
	var size int
	for range 11 {
		w := httptest.NewRecorder()
		start := time.Now()
		a.web.render(w, true, "csrf", "", "")
		times = append(times, time.Since(start))
		if !bytes.Contains(w.Body.Bytes(), []byte("</html>")) || !bytes.Contains(w.Body.Bytes(), []byte(s.Devices[0].ID)) {
			t.Fatal("неполная страница")
		}
		size = w.Body.Len()
	}
	slices.Sort(times)
	t.Logf("HTML %d bytes median %s min %s max %s", size, times[5], times[0], times[10])
	startAt := time.Now()
	if e := b.syncOnce(t.Context()); e != nil {
		t.Fatal(e)
	}
	full := time.Since(startAt)
	if len(b.data.Network.Devices) != conf.DeviceMax || len(b.data.Network.Members) != 256 {
		t.Fatal("неполный снимок")
	}
	t.Logf("full xlink %d bytes %s", len(a.snapshot.data), full)
	a.mu.Lock()
	err = a.commit("тест", "отзыв", "", func(s *Network) error { s.Devices[65535].Revoked = true; return nil })
	a.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	startAt = time.Now()
	if e := b.syncOnce(t.Context()); e != nil {
		t.Fatal(e)
	}
	elapsed := time.Since(startAt)
	if !b.data.Network.Devices[65535].Revoked || len(a.delta) == 0 {
		t.Fatal("нет отзыва")
	}
	t.Logf("incremental xlink %d bytes %s", len(a.delta), elapsed)
	startAt = time.Now()
	if e := b.syncOnce(t.Context()); e != nil {
		t.Fatal(e)
	}
	t.Logf("unchanged xlink %s", time.Since(startAt))
}

func TestJournalRestart(t *testing.T) {
	c := config(t)
	n, e := Open(c, "", "")
	if e != nil {
		t.Fatal(e)
	}
	link, e := n.issue(grant(), "", "")
	if e != nil {
		t.Fatal(e)
	}
	_, body, _ := invite.Open(link, "")
	target, _ := invite.ParseTarget(body)
	key := random()
	if _, e = n.register(target.Token, key, ""); e != nil {
		t.Fatal(e)
	}
	m, e := Open(c, "", "")
	if e != nil {
		t.Fatal(e)
	}
	if slot, _, rights := m.Lookup(key); slot != 0 || rights&provider.Tun == 0 || m.data.Network.Tokens[0].Used != 1 {
		t.Fatal("не применён журнал")
	}
	if e = m.save(m.data.Network); e != nil {
		t.Fatal(e)
	}
	fresh, e := Open(c, "", "")
	if e != nil || len(fresh.journal.Changes) > 0 || fresh.data.Network.Revision != n.data.Network.Revision {
		t.Fatal("повтор журнала", e)
	}
}

func fillNodes(t *testing.T, s *Network, root Key) {
	t.Helper()
	for i := len(s.Members); i < xlink.MaxNodes; i++ {
		addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 1, byte(i)}), 8443)
		key := pub(random())
		if err := s.add(Member{ID: id(key), Key: key, Issuer: verifyKey(random()), TLSPublic: verifyKey(random()), Panel: addr, Address: addr}, root); err != nil {
			t.Fatal(err)
		}
	}
}

// Предложить все 256 нод, но разрешить соединение только с последней
// живой. Если индекс упакован в старые шесть бит XSB2, импорт не пройдёт.
func TestBootstrapLastNode(t *testing.T) {
	c := config(t)
	c.Domain = "lab"
	n, e := Open(c, "", "")
	if e != nil {
		t.Fatal(e)
	}
	root, e := n.root()
	if e != nil {
		t.Fatal(e)
	}
	s := n.data.Network.clone()
	fillNodes(t, &s, root)
	last := len(s.Members) - 1
	s.Members[0], s.Members[last] = s.Members[last], s.Members[0]
	if e = s.sign(root); e != nil {
		t.Fatal(e)
	}
	if e = n.save(s); e != nil {
		t.Fatal(e)
	}
	start(t, n)
	g := grant()
	for _, m := range s.Members {
		g.Nodes = append(g.Nodes, m.ID)
	}
	link, e := n.issue(g, "", "")
	if e != nil {
		t.Fatal(e)
	}
	raw, e := bootstrap.Import(t.Context(), link, "", nil)
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Contains(raw, []byte("Endpoint = aa.lab.xst\n")) || bytes.Contains(raw, []byte("127.0.0.1")) {
		t.Fatal("неверное имя или открытый адрес")
	}
	cfg, sec, e := conf.Parse(raw, conf.RoleSpoke)
	if e != nil {
		t.Fatal(e)
	}
	defer sec.Wipe()
	if len(cfg.Trust.Names) != 256 || cfg.Peers[0].Pub != s.Members[last].Key || cfg.Peers[0].EndpointPort != c.Hub {
		t.Fatal("неверная нода")
	}
	if e = dial(raw, provider.Link); e != nil {
		t.Fatal(e)
	}
	g.Nodes = append(g.Nodes, g.Nodes[0])
	if _, e = n.issue(g, "", ""); e == nil {
		t.Fatal("разрешена 257-я запись")
	}
}
