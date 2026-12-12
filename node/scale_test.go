package node

import (
	"crypto/sha256"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/splify2/xsteer/bootstrap"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/internal/desktop"
	"github.com/splify2/xsteer/invite"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
)

func TestNamesJournal(t *testing.T) {
	c := config(t)
	c.Domain = "sub.provider"
	c.IPv6 = "fd00::7"
	c.Tunnel = "10.77.0.1"
	a, e := Open(c, "", "")
	if e != nil {
		t.Fatal(e)
	}
	g := grant()
	g.Role = "join"
	g.NodeLabel = "bb"
	if _, e = a.issue(g, "", ""); e != nil {
		t.Fatal(e)
	}
	if _, e = a.issue(g, "", ""); e == nil {
		t.Fatal("повторная бронь")
	}
	g.NodeLabel = "-bad"
	if _, e = a.issue(g, "", ""); e == nil {
		t.Fatal("неверная метка")
	}
	g.NodeLabel = ""
	if _, e = a.issue(g, "", ""); e != nil {
		t.Fatal(e)
	}
	reopened, e := Open(c, "", "")
	if e != nil {
		t.Fatal(e)
	}
	s := reopened.data.Network
	if s.Members[0].Name != "aa.sub.provider.xst" || len(s.Tokens) != 2 || s.Tokens[1].NodeLabel != "ab" || s.Revision != 3 {
		t.Fatal("потеря ревизии или имени")
	}
	d, err := xlink.Verify(s.Signed, provider.Trust{Root: s.Root}, uint64(now()))
	if err != nil || d.Nodes[0].IPv6.String() != c.IPv6 || d.Nodes[0].Tunnel.String() != c.Tunnel {
		t.Fatal("адреса каталога", err)
	}
	if e := os.Rename(a.journalPath(2), a.path("missing")); e != nil {
		t.Fatal(e)
	}
	if _, e := Open(c, "", ""); e == nil {
		t.Fatal("пропуск ревизии в журнале")
	}
	if e := os.Rename(a.path("missing"), a.journalPath(2)); e != nil {
		t.Fatal(e)
	}
	c.Domain = "other"
	if _, e = Open(c, "", ""); e == nil {
		t.Fatal("смена домена")
	}
}
func TestAuditRotation(t *testing.T) {
	n := Node{cfg: Config{Dir: t.TempDir()}}
	s := Network{AuditKey: random()}
	for i := range MaxAudit {
		s.push(Event{Time: int64(i)})
	}
	if e := n.archive(s); e != nil {
		t.Fatal(e)
	}
	s.record("actor", "test", "192.0.2.1")
	if len(s.Audit) != MaxAudit || s.AuditHead != 1 || s.recent(MaxAudit-1, 1)[0].Time != 1 || s.source(s.recent(0, 1)[0]) != "192.0.2.1" {
		t.Fatal("кольцо")
	}
	if info, e := os.Stat(n.path("audit.jsonl")); e != nil || info.Size() == 0 {
		t.Fatal("файл ротации")
	}
	if e := os.Truncate(n.path("audit.jsonl"), 32<<20); e != nil {
		t.Fatal(e)
	}
	if e := n.archive(s); e != nil {
		t.Fatal(e)
	}
	if info, e := os.Stat(n.path("audit.jsonl.1")); e != nil || info.Size() != 32<<20 {
		t.Fatal("ротация архива", e)
	}
}

// Реальные TLS, Noise и запись на том. Только две активные ноды, остальные
// участники и устройства синтетические. Включается отдельно для воспроизводимости.
func TestScale(t *testing.T) {
	if os.Getenv("XSTEER_SCALE") == "" {
		t.Skip("XSTEER_SCALE=1")
	}
	cfg := config(t)
	cfg.Domain = "scale"
	a, e := Open(cfg, "", "")
	if e != nil {
		t.Fatal(e)
	}
	g := grant()
	g.Role = "join"
	link, e := a.issue(g, "", "")
	if e != nil {
		t.Fatal(e)
	}
	start(t, a)
	b, e := Open(config(t), link, "")
	if e != nil {
		t.Fatal(e)
	}
	a.mu.Lock()
	s := a.data.Network.clone()
	root, e := a.root()
	if e != nil {
		a.mu.Unlock()
		t.Fatal(e)
	}
	for i := 2; i < xlink.MaxNodes; i++ {
		addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), 8443)
		key := random()
		if e = s.add(Member{ID: id(key), Key: key, Issuer: verifyKey(random()), TLSPublic: verifyKey(random()), Address: addr, Panel: addr}, root); e != nil {
			a.mu.Unlock()
			t.Fatal(i, e)
		}
	}
	s.Tokens = nil
	g = grant()
	for _, m := range s.Members {
		g.Nodes = append(g.Nodes, m.ID)
	}
	for i := range MaxTokens {
		digest := sha256.Sum256([]byte(fmt.Sprint(i)))
		tok := Token{ID: id(digest), Grant: g, Digest: digest}
		tok.Limit = 4
		tok.Used = 4
		s.Tokens = append(s.Tokens, tok)
	}
	s.index = nil
	parent := s.member(a.id).Parent
	issuer := signing(a.data.Issuer)
	for i := range MaxDevices {
		key := random()
		chain, err := (provider.Cert{Role: provider.Device, Rights: 3, Start: uint64(now()), End: uint64(g.Until), Key: key}).Issue(issuer, parent)
		if err != nil {
			a.mu.Unlock()
			t.Fatal(err)
		}
		s.Devices = append(s.Devices, Device{ID: id(key), Token: s.Tokens[i/4].ID, Slot: i, Key: key, Chain: chain})
	}
	for len(s.Audit) < MaxAudit {
		s.record("admin", "test", "127.0.0.1")
	}
	s.Revision++
	e = a.save(s)
	a.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	var times []time.Duration
	for i := 0; i < 6; i++ {
		w := httptest.NewRecorder()
		start := time.Now()
		a.web.render(w, true, "csrf", "", "")
		if i != 0 {
			times = append(times, time.Since(start))
		}
		if !strings.Contains(w.Body.String(), "</html>") {
			t.Fatal("неполная страница")
		}
		if i == 0 {
			t.Logf("HTML %d bytes", w.Body.Len())
		}
	}
	t.Log("render", times)
	start := time.Now()
	if e = b.syncOnce(t.Context()); e != nil {
		t.Fatal(e)
	}
	elapsed := time.Since(start)
	packet, _ := a.pack(0)
	t.Logf("full %v, %d bytes, %d frames", elapsed, len(packet), (len(packet)+7999)/8000)
	if len(b.data.Network.Devices) != MaxDevices || len(b.data.Network.Tokens) != MaxTokens {
		t.Fatal("неполный снимок")
	}
	for i := range 5 {
		base := b.data.Network.Revision
		a.mu.Lock()
		start = time.Now()
		e = a.commit("admin", "revoke", "", func(s *Network) error { s.Devices[MaxDevices-1-i].Revoked = true; return nil })
		commit := time.Since(start)
		a.mu.Unlock()
		if e != nil {
			t.Fatal(e)
		}
		start = time.Now()
		if e = b.syncOnce(t.Context()); e != nil {
			t.Fatal(e)
		}
		elapsed = time.Since(start)
		packet, _ = a.pack(base)
		t.Logf("commit %v, delta %v, %d bytes", commit, elapsed, len(packet))
		if !b.data.Network.Devices[MaxDevices-1-i].Revoked || len(packet) > 2000 {
			t.Fatal("дельта")
		}
	}
}

func TestNamedProfile(t *testing.T) {
	c := config(t)
	c.Domain = "example"
	a, e := Open(c, "", "")
	if e != nil {
		t.Fatal(e)
	}
	start(t, a)
	token, e := a.issue(grant(), "", "")
	if e != nil {
		t.Fatal(e)
	}
	raw, e := bootstrap.Import(t.Context(), token, "", nil)
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(string(raw), "Endpoint = aa.example.xst:") || strings.Contains(string(raw), "127.0.0.1") {
		t.Fatal("адрес в профиле")
	}
	for _, bad := range []string{"ab.example.xst", "127.0.0.1", "aa.fake.xst"} {
		if _, _, e = conf.Parse([]byte(strings.ReplaceAll(string(raw), "aa.example.xst", bad)), conf.RoleSpoke); e == nil {
			t.Fatal(bad)
		}
	}
	move, e := invite.Seal(invite.Device, raw, "")
	if e != nil {
		t.Fatal(e)
	}
	p, e := desktop.Import(t.Context(), move, "", nil)
	if e != nil || !strings.HasPrefix(p.Nodes[0].Endpoint, "aa.example.xst:") {
		t.Fatal(e)
	}
	cfg, sec, e := p.Open()
	if e != nil {
		t.Fatal(e)
	}
	defer sec.Wipe()
	directory, e := xlink.Verify(cfg.SignedNodes, cfg.Trust, uint64(now()))
	if e != nil {
		t.Fatal(e)
	}
	root, e := a.root()
	if e != nil {
		t.Fatal(e)
	}
	directory.Nodes[0].Addr = netip.AddrPortFrom(netip.MustParseAddr("192.0.2.3"), directory.Nodes[0].Addr.Port())
	cfg.SignedNodes, e = directory.Sign(signing(root))
	if e != nil {
		t.Fatal(e)
	}
	next, e := conf.Render(cfg, sec)
	if e != nil {
		t.Fatal(e)
	}
	move, e = invite.Seal(invite.Device, []byte(next), "")
	if e != nil {
		t.Fatal(e)
	}
	other, e := desktop.Import(t.Context(), move, "", nil)
	if e != nil {
		t.Fatal(e)
	}
	merged, e := p.AddNodes(other)
	if e != nil {
		t.Fatal(e)
	}
	updated, newSec, e := merged.Open()
	if e != nil {
		t.Fatal(e)
	}
	defer newSec.Wipe()
	if updated.Peers[0].Endpoint != "192.0.2.3" || updated.TLSName != "192.0.2.3" || sec.Priv != newSec.Priv || updated.Peers[0].Pub != cfg.Peers[0].Pub {
		t.Fatal("при смене адреса должны сохраниться ключи и проверка TLS")
	}
	p.Nodes[0].Endpoint = "127.0.0.1:8443"
	if _, _, e = p.Open(); e == nil {
		t.Fatal("подмена Windows")
	}
}

func TestSlots(t *testing.T) {
	used := map[uint32]bool{0x0a4d0001: true, 0x0a4c0000: true, 0x0a4dffff: true}
	for i := range MaxDevices {
		ip := deviceIP(i)
		if ip&0xfffe0000 != 0x0a4c0000 || used[ip] {
			t.Fatalf("слот %d, адрес %08x", i, ip)
		}
		used[ip] = true
	}
}
