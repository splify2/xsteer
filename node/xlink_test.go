package node

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/splify2/xsteer/bootstrap"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/internal/desktop"
	"github.com/splify2/xsteer/invite"
	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/service"
	"github.com/splify2/xsteer/transport"
	"github.com/splify2/xsteer/xlink"
)

// Панель и пересылка делят режим 4. Обе операции должны работать после
// синхронизации, с проверкой IP и цепочки на обоих внешних соединениях.
func TestTLSRelay(t *testing.T) {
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
	start(t, b)
	device := grant()
	device.Rights |= provider.Down
	link, err = a.issue(device, "", "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := bootstrap.Import(t.Context(), link, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := invite.Seal(invite.Device, raw, ""); err != nil {
		t.Fatal("перенос профиля двух нод", len(raw), err)
	}
	if err := b.syncOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	c, sec, err := conf.Parse(raw, conf.RoleSpoke)
	if err != nil {
		t.Fatal(err)
	}
	defer sec.Wipe()
	if c.TLSName == a.cfg.IP || c.TLSName != c.SNI || c.TLSMode == "legacy" || len(c.TLSCA) == 0 {
		t.Fatal("нет настроек TLS")
	}
	other := *c
	other.TLSName = "wrong.invalid"
	for _, quic := range []bool{false, true} {
		if nc, err := dialHub(&other, quic); err == nil {
			nc.Close()
			t.Fatal("принят неверный адрес TLS")
		}
	}
	dir, err := xlink.Verify(c.SignedNodes, c.Trust, uint64(now()))
	if err != nil || len(dir.Nodes) != 2 {
		t.Fatal("каталог входов", err)
	}
	entry := dir.Nodes[1]
	carrier, err := transport.NewClientWithCA(c.SNI, "", c.TLSCA)
	if err != nil {
		t.Fatal(err)
	}
	d := xlink.Dialer{Carrier: carrier, Priv: sec.Priv, Trust: c.Trust, Exit: c.Peers[0].Pub}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	path := xlink.Path{Key: entry.Key, Addr: entry.Addr, Transport: 2}
	src := t.TempDir() + "/data"
	if err := os.WriteFile(src, []byte("xdown через xlink"), 0600); err != nil {
		t.Fatal(err)
	}
	hash, err := service.Publish(a.path("objects"), src)
	if err != nil {
		t.Fatal(err)
	}
	sources, err := service.Sources(c, sec, true)
	if err != nil || len(sources) < 2 {
		t.Fatal("нет составного пути xdown", err)
	}
	if err := service.Fetch(ctx, sources[1:2], fmt.Sprintf("%x", hash), src+".out", service.Options{Jobs: 1}); err != nil {
		t.Fatal(err)
	}
	q, _, err := d.Probe(ctx, path, false, xlink.Report{})
	if err != nil || q.Rate == 0 {
		t.Fatal("проба через вход", q, err)
	}
	nc, err := d.Dial(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	s, err := noise.Connect(nc, sec.Priv, d.Exit, "", c.Trust, noise.Channel{Mode: noise.PathMode, Mask: provider.Tun})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	nc.SetDeadline(time.Now().Add(3 * time.Second))
	report := xlink.Report{Rate: 783, Class: xlink.Plateau, Confidence: 80}
	if err := s.Tx.WriteLink(s.S, xlink.ReportOp, 1, report.Encode()); err != nil {
		t.Fatal(err)
	}
	s.Service = 2
	f, body, err := s.Read()
	if err != nil || f.Op != xlink.ReplyOp || len(body) <= xlink.ReportSize || s.Channel.Peer.Key != d.Exit {
		t.Fatal("отчёт со сквозного пути", err)
	}
	list, err := xlink.ReadDirectory(body[xlink.ReportSize:], c.Trust, uint64(now()))
	if err != nil || len(list.Nodes) != 2 {
		t.Fatal("каталог в ответе хаба", err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stats[a.id].Rate != int(report.Rate) {
		t.Fatal("замер не попал в панель выхода")
	}
}

func TestUpgradeSingleNode(t *testing.T) {
	cfg := config(t)
	a, err := Open(cfg, "", "")
	if err != nil {
		t.Fatal(err)
	}
	old := a.data.Network
	old.TLSCA = nil
	a.data.TLSPrivate = Key{}
	m := old.member(a.id)
	m.TLSPublic, m.TLSCert = Key{}, nil
	k, err := a.root()
	if err != nil {
		t.Fatal(err)
	}
	old.Domain, m.Name = "", ""
	legacy := xlink.Directory{Start: uint64(now() - 10), End: uint64(now() + 3600), Nodes: []xlink.Node{{Key: m.Key, Addr: m.Address, Modes: 3}}}
	old.Signed, err = legacy.Sign(signing(k))
	if err != nil {
		t.Fatal(err)
	}
	old.Signed[24] ^= 1
	if err := a.save(old); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(cfg, "", ""); err == nil {
		t.Fatal("перевыпуск подменённого каталога")
	}
	old.Signed[24] ^= 1
	if err := a.save(old); err != nil {
		t.Fatal(err)
	}
	b, err := Open(cfg, "", "")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Open(cfg, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if c.data.TLSPrivate == (Key{}) || c.data.TLSPrivate != b.data.TLSPrivate || c.data.Private != a.data.Private || c.data.Network.Root != old.Root {
		t.Fatal("перевыпуск ключей при перезапуске")
	}
}

func TestFullDirectoryTransfer(t *testing.T) {
	cfg := config(t)
	n, err := Open(cfg, "", "")
	if err != nil {
		t.Fatal(err)
	}
	root, err := n.root()
	if err != nil {
		t.Fatal(err)
	}
	small := append([]byte(nil), n.data.Network.Signed...)
	for i := 1; i < xlink.MaxNodes; i++ {
		addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 1, byte(i)}), 8443)
		k := pub(random())
		err := n.data.Network.add(Member{ID: id(k), Key: k, Issuer: verifyKey(random()), TLSPublic: verifyKey(random()), Panel: addr, Address: addr}, root)
		if err != nil {
			t.Fatal(err)
		}
	}
	start(t, n)
	g := grant()
	g.Label = strings.Repeat("X", 64)
	link, err := n.issue(g, "", "")
	if err != nil {
		t.Fatal(err)
	}
	b, err := bootstrap.Import(t.Context(), link, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	move, err := invite.Seal(invite.Device, b, "")
	if err != nil {
		t.Fatal("размер профиля", len(b), err)
	}
	raw, err := bootstrap.Import(t.Context(), move, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	c, sec, err := conf.Parse(raw, conf.RoleSpoke)
	if err != nil {
		t.Fatal(err)
	}
	defer sec.Wipe()
	list, err := xlink.Verify(c.SignedNodes, c.Trust, uint64(now()))
	if err != nil || len(list.Nodes) != xlink.MaxNodes || c.TokenLabel != g.Label || len(c.TLSCA) == 0 {
		t.Fatal("перенос всех нод", err)
	}

	p, err := desktop.Import(t.Context(), move, "", nil)
	if err != nil || len(p.Nodes) != xlink.MaxNodes {
		t.Fatal("импорт Windows", err)
	}
	c.SignedNodes = small
	text, err := conf.Render(c, sec)
	if err != nil {
		t.Fatal(err)
	}
	old := p
	old.Config = text
	old.Nodes = p.Nodes[:1]
	old.Selected = 0
	p, err = old.AddNodes(p)
	if err != nil || len(p.Nodes) != xlink.MaxNodes {
		t.Fatal("обновление Windows", err)
	}
	p.Selected = xlink.MaxNodes - 1
	selected, key, err := p.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Wipe()
	last := list.Nodes[p.Selected]
	if selected.Peers[0].Name != last.Name || selected.TLSName != list.SNI[0] || selected.Peers[0].Pub != last.Key {
		t.Fatal("выбор последней ноды")
	}
	p.Nodes[p.Selected].Endpoint = last.Addr.String()
	if _, _, err = p.Open(); err == nil {
		t.Fatal("подмена имени на IP")
	}
}
