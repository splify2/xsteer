package node

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/splify2/xsteer/bootstrap"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/internal/desktop"
	"github.com/splify2/xsteer/invite"
	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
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
	link, err = a.issue(grant(), "", "")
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
	if c.TLSName != a.cfg.IP || c.TLSMode == "legacy" || len(c.TLSCA) == 0 {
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
	carrier, err := transport.NewClientWithCA(entry.Addr.Addr().String(), "", c.TLSCA)
	if err != nil {
		t.Fatal(err)
	}
	d := xlink.Dialer{Carrier: carrier, Priv: sec.Priv, Trust: c.Trust, Exit: c.Peers[0].Pub}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	path := xlink.Path{Key: entry.Key, Addr: entry.Addr, Transport: 2}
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
	for i := 1; i < xlink.MaxNodes; i++ {
		addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 1, byte(i)}), 8443)
		k := pub(random())
		err := n.data.Network.add(Member{ID: id(k), Key: k, Issuer: verifyKey(random()), TLSPublic: verifyKey(random()), Panel: addr, Address: addr}, root)
		if err != nil {
			t.Fatal(err)
		}
	}
	g := grant()
	for _, m := range n.data.Network.Members {
		g.Nodes = append(g.Nodes, m.ID)
	}
	start(t, n)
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
	if cli := os.Getenv("STEER_XNODE_TEST"); cli != "" {
		file := filepath.Join(t.TempDir(), "full.conf")
		cmd := exec.Command(cli, "xsteer-bootstrap", file)
		cmd.Stdin = strings.NewReader(move + "\n")
		if err := cmd.Run(); err != nil {
			t.Fatal("импорт 256 нод в steer", err)
		}
		back, err := exec.Command(cli, "xsteer-link", file).Output()
		if err != nil {
			t.Fatal("экспорт 256 нод из steer", err)
		}
		move = strings.TrimSpace(string(back))
	}
	profile, err := desktop.Import(t.Context(), move, "", nil)
	if err != nil || len(profile.Nodes) != 256 || len(move) != invite.MaxLength {
		t.Fatal("импорт Windows", err)
	}
	profile.Selected = 255
	selected, secrets, err := profile.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer secrets.Wipe()
	if selected.Peers[0].Pub != n.data.Network.Members[255].Key || selected.TLSName != "127.0.1.255" {
		t.Fatal("выбор последней ноды")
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
}
