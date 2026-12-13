package node

import (
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/splify2/xsteer/hub"
	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
)

func TestNamesAndLimits(t *testing.T) {
	c := config(t)
	c.Domain = "example"
	a, e := Open(c, "", "")
	if e != nil {
		t.Fatal(e)
	}
	c.Domain = "other"
	if _, e = Open(c, "", ""); e == nil {
		t.Fatal("изменение домена")
	}
	g := grant()
	g.Role = "join"
	if _, e = a.issue(g, "", ""); e != nil {
		t.Fatal(e)
	}
	g.NodeName = "eu-1"
	if _, e = a.issue(g, "", ""); e != nil {
		t.Fatal(e)
	}
	if _, e = a.issue(g, "", ""); e == nil {
		t.Fatal("повтор")
	}
	g.NodeName = "a.b"
	if _, e = a.issue(g, "", ""); e == nil {
		t.Fatal("лишняя метка")
	}
	s := a.data.Network
	if s.Members[0].Name != "aa.example.xst" || s.Tokens[0].NodeName != "ab.example.xst" || s.Tokens[1].NodeName != "eu-1.example.xst" {
		t.Fatal("имена")
	}
	s.Members[0].Name = "ba.example.xst"
	if s.validate() == nil {
		t.Fatal("подмена")
	}
	seen := map[uint32]bool{}
	for i := range hub.DeviceSlots {
		v := deviceIP(i)
		if seen[v] || v&0xfffe0000 != 0x0a4c0000 || v == 0x0a4dffff || v == 0x0a4d0001 {
			t.Fatal(i)
		}
		seen[v] = true
	}
}
func TestAuditRotation(t *testing.T) {
	n := Node{cfg: Config{Dir: t.TempDir()}}
	s := Network{Revision: 42, Audit: make([]Event, maxAudit)}
	s.Audit[0].Actor = "first"
	if err := n.archive(s); err != nil {
		t.Fatal(err)
	}
	s.record("last", "test", "127.0.0.1")
	if len(s.Audit) != maxAudit || s.Cursor != 1 || s.Audit[0].Actor != "last" || s.source(s.Audit[0]) != "127.0.0.1" {
		t.Fatal("кольцо")
	}
	info, e := os.Stat(n.path("audit-00000000000000000042.jsonl"))
	if e != nil || info.Size() == 0 || info.Mode().Perm() != 0600 {
		t.Fatal(e)
	}
}

// XNODE_SCALE=1 go test -count=1 -run '^TestScale$' -v ./node
func TestScale(t *testing.T) {
	if os.Getenv("XNODE_SCALE") != "1" {
		t.Skip("стенд полной сети")
	}
	cfg := config(t)
	cfg.Domain = "scale"
	cfg.Pool = "10.76.0.0/15"
	n, e := Open(cfg, "", "")
	if e != nil {
		t.Fatal(e)
	}
	start(t, n)
	g := grant()
	g.Role = "join"
	g.NodeName = "replica"
	link, e := n.issue(g, "", "")
	if e != nil {
		t.Fatal(e)
	}
	replica, e := Open(config(t), link, "")
	if e != nil {
		t.Fatal(e)
	}
	n.mu.Lock()
	s := n.data.Network.clone()
	root, e := n.root()
	n.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	for i := len(s.Members); i < xlink.MaxNodes; i++ {
		k := pub(random())
		addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 1, 1, byte(i)}), 8443)
		if e = s.add(Member{ID: id(k), Key: k, Issuer: verifyKey(random()), TLSPublic: verifyKey(random()), Address: addr, Panel: addr}, root); e != nil {
			t.Fatal(e)
		}
	}
	g = grant()
	g.Limit = 32
	for _, m := range s.Members {
		g.Nodes = append(g.Nodes, m.ID)
	}
	if !s.validGrant(g) {
		t.Fatal("токен с 256 нодами")
	}
	for i := range maxTokens {
		h := random()
		grant := g
		if i != 0 {
			grant.Nodes = nil
		}
		s.Tokens = append(s.Tokens[:i], Token{Grant: grant, ID: id(h), Digest: h, Used: 4})
	}
	if s.reindex() != nil {
		t.Fatal("индекс")
	}
	lastPrivate := random()
	for i := range hub.DeviceSlots {
		k := random()
		if i == hub.DeviceSlots-1 {
			k = pub(lastPrivate)
		}
		d := Device{Key: k, ID: id(k), Slot: i, Token: s.Tokens[i%maxTokens].ID}
		if e = n.approve(&s, &d); e != nil {
			t.Fatal(e)
		}
		s.Devices = append(s.Devices, d)
	}
	for len(s.Audit) < maxAudit {
		s.record("admin", "Выдано приглашение", "127.0.0.1")
	}
	s.Revision++
	n.mu.Lock()
	e = n.save(s)
	n.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	if slot, _, rights := n.Lookup(s.Devices[65535].Key, false); slot != 65535 || rights&provider.Tun == 0 {
		t.Fatal("последний слот")
	}
	last := s.Devices[hub.DeviceSlots-1]
	manager := s.member(n.id)
	clientTrust := provider.Trust{Root: s.Root, Names: s.index.names, Chain: last.Chain}
	conn, err := dialMember(t.Context(), *manager, s.TLSCA, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	session, err := noise.Connect(conn, lastPrivate, manager.Key, "", clientTrust, noise.Channel{Mask: provider.Tun})
	if err != nil {
		t.Fatal("xtun последнего слота", err)
	}
	session.Close()
	conn.Close()
	var rendered time.Duration
	var page string
	for range 10 {
		w := httptest.NewRecorder()
		before := time.Now()
		n.web.render(w, true, "csrf", "", "", nil)
		rendered += time.Since(before)
		page = w.Body.String()
		if !strings.Contains(page, "Всего 65536") || !strings.Contains(page, `<section id="audit"`) || !strings.Contains(page, "</html>") {
			t.Fatal("неполная страница", len(page))
		}
	}
	t.Logf("HTML 10x, среднее %v, %d байт", rendered/10, len(page))
	// Только синтетическая страница для автономного теста в Chromium.
	if path := os.Getenv("XNODE_SCALE_HTML"); path != "" {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.WriteString(page)
		if closeErr := f.Close(); err != nil || closeErr != nil {
			t.Fatal(err, closeErr)
		}
	}
	before := time.Now()
	if e = replica.syncOnce(t.Context()); e != nil {
		t.Fatal(e)
	}
	elapsed := time.Since(before)
	next := &replica.data.Network
	if len(next.Devices) != hub.DeviceSlots || next.Revision != s.Revision || next.device(s.Devices[65535].Key) == nil || len(next.Audit) != maxAudit {
		t.Fatal("неполная реплика")
	}
	st, e := os.Stat(replica.path("state.json"))
	if e != nil {
		t.Fatal(e)
	}
	n.mu.Lock()
	packed := len(n.packed.data)
	n.mu.Unlock()
	t.Logf("полный xlink %v, %d байт, %d частей, state.json %d", elapsed, packed, (packed+7999)/8000, st.Size())
	before = time.Now()
	for range 5 {
		if e = replica.syncOnce(t.Context()); e != nil {
			t.Fatal(e)
		}
	}
	t.Logf("без изменений 5x, среднее %v", time.Since(before)/5)
	before = time.Now()
	n.mu.Lock()
	e = n.commit("admin", "Отзыв устройства", "127.0.0.1", func(next *Network) error {
		next.device(last.Key).Revoked = true
		return nil
	})
	n.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("локальный отзыв с ротацией и записью состояния %v", time.Since(before))
	before = time.Now()
	if e = replica.syncOnce(t.Context()); e != nil {
		t.Fatal(e)
	}
	if slot, _, rights := replica.Lookup(last.Key, false); slot != -1 || rights != 0 || !next.device(last.Key).Revoked || next.Cursor != 1 {
		t.Fatal("отзыв последнего слота")
	}
	t.Logf("xlink после одного отзыва %v", time.Since(before))
	t.Logf("%d нод, %d устройств, %d токенов, %d событий", len(next.Members), len(next.Devices), len(next.Tokens), len(next.Audit))
}
