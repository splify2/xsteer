package node

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/splify2/xsteer/bootstrap"
	"github.com/splify2/xsteer/client"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/tun"
	"github.com/splify2/xsteer/xlink"
)

func TestRenewalAndRotation(t *testing.T) {
	a, e := Open(config(t), "", "")
	if e != nil {
		t.Fatal(e)
	}
	start(t, a)
	g := grant()
	g.Role = "join"
	link, e := a.issue(g, "", "")
	if e != nil {
		t.Fatal(e)
	}
	b, e := Open(config(t), link, "")
	if e != nil {
		t.Fatal(e)
	}
	start(t, b)
	g = grant()
	g.Until = now() + 30*86400
	link, e = a.issue(g, "", "")
	if e != nil {
		t.Fatal(e)
	}
	raw, e := bootstrap.Import(t.Context(), link, "", nil)
	if e != nil {
		t.Fatal(e)
	}
	c, k, e := conf.Parse(raw, conf.RoleSpoke)
	if e != nil {
		t.Fatal(e)
	}
	defer k.Wipe()
	dev := pub(k.Priv)
	old := c.Trust
	if d := leafEnd(old.Chain) - uint64(now()); d > 7*86400 || d < 7*86400-10 {
		t.Fatal("срок устройства", d)
	}
	trust, _ := a.Directory()
	if d := leafEnd(trust.Chain) - uint64(now()); d > 30*86400 || d < 30*86400-10 {
		t.Fatal("срок хаба", d)
	}
	if e = a.change("тест", "срок", "", func(s *Network) error {
		d := s.device(dev)
		d.Chain, e = (provider.Cert{Role: provider.Device, Rights: 3, Key: dev, Start: uint64(now()), End: uint64(now() + 86400)}).Issue(signing(a.data.Issuer), s.member(a.id).Parent)
		return e
	}); e != nil {
		t.Fatal(e)
	}
	a.maintenance()
	if e = b.syncOnce(t.Context()); e != nil {
		t.Fatal(e)
	}
	a.mu.Lock()
	end := leafEnd(a.data.Network.device(dev).Chain)
	a.mu.Unlock()
	if end < uint64(now()+6*86400) {
		t.Fatal("не продлён")
	}
	form := url.Values{"id": {a.id}}
	if _, e = a.web.action("rotate-root", "", &http.Request{PostForm: form}); e == nil {
		t.Fatal("нет подтверждения")
	}
	form.Set("confirm", "yes")
	if _, e = a.web.action("rotate-root", "", &http.Request{PostForm: form}); e != nil {
		t.Fatal(e)
	}
	if e = b.syncOnce(t.Context()); e != nil {
		t.Fatal("переход реплики", e)
	}
	current, signed := b.Directory()
	if len(b.update(dev)) == 0 {
		t.Fatal("нет обновления на реплике после смены корня")
	}
	if current.Root == old.Root || current.Previous != old.Root {
		t.Fatal("корень")
	}
	if _, e = current.Verify(old.Chain, dev, false, 1, uint64(now())); e != nil {
		t.Fatal("старый клиент", e)
	}
	if _, e = current.Verify(old.Chain, dev, false, 1, current.PreviousUntil); e == nil {
		t.Fatal("старый корень")
	}
	nc, e := dialHub(c, false)
	if e != nil {
		t.Fatal(e)
	}
	defer nc.Close()
	x, e := noise.Connect(nc, k.Priv, c.Peers[0].Pub, c.SNI, old, noise.Channel{Mode: 1, Mask: provider.Link})
	if e != nil {
		t.Fatal(e)
	}
	defer x.Close()
	nc.SetDeadline(time.Now().Add(5 * time.Second))
	if e = x.Write(xlink.UpdateOp, 0, nil); e != nil {
		t.Fatal(e)
	}
	data, e := readParts(x, xlink.UpdateMax)
	if e != nil {
		t.Fatal(e)
	}
	x.Write(4, 0, nil)
	proof, chain, list, crl, e := xlink.DecodeUpdate(data)
	if e != nil {
		t.Fatal(e)
	}
	v, e := old.Transition(proof, "local", uint64(now()))
	if e != nil || v.Key != current.Root || !bytes.Equal(signed, list) {
		t.Fatal("переход", e)
	}
	if _, e = current.Verify(chain, dev, false, 1, uint64(now())); e != nil {
		t.Fatal(e)
	}
	if _, e = current.VerifyRevocations(crl, "local", uint64(now())); e != nil {
		t.Fatal(e)
	}
	updated, e := c.WithCredentials(conf.Credentials{Cross: proof, Chain: chain, Nodes: list}, k.Priv)
	if e != nil || updated.Trust.Root != current.Root {
		t.Fatal("обновление профиля Go", e)
	}
	func() {
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		done := make(chan error, 1)
		received := make(chan conf.Credentials, 1)
		d := &testDevice{make(chan []byte, 1), make(chan []byte, 1)}
		go func() {
			done <- client.Run(ctx, client.Options{Managed: true, NoNetWatch: true, Conns: 1, Devs: []tun.Device{d}, Conf: c, Sec: k,
				Logf: t.Logf, Credentials: func(u conf.Credentials) error { received <- u; return nil }})
		}()
		defer func() { cancel(); <-done }()
		select {
		case u := <-received:
			if !bytes.Equal(u.Chain, chain) || !bytes.Equal(u.Cross, proof) {
				t.Fatal("неверный ответ xlink")
			}
		case <-ctx.Done():
			t.Fatal("нет автоматического обновления Go")
		}
	}()
	if bin := os.Getenv("STEER_XNODE_PACKET"); bin != "" {
		dir := t.TempDir()
		c.Transport = "quic"
		oldText, e := conf.Render(c, k)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(dir+"/old", []byte(oldText), 0600); e != nil {
			t.Fatal(e)
		}
		if msg, e := exec.CommandContext(t.Context(), bin, dir+"/old", dir+"/new").CombinedOutput(); e != nil {
			t.Fatalf("steer: %v %s", e, msg)
		}
		after, sec, e := conf.Load(dir+"/new", conf.RoleSpoke)
		if e != nil {
			t.Fatal(e)
		}
		defer sec.Wipe()
		if after.Trust.Root != current.Root || sec.Priv != k.Priv || !bytes.Equal(after.Trust.Chain, chain) {
			t.Fatal("переход steer")
		}
	}
	if e = a.change("тест", "отзыв", "", func(s *Network) error { s.device(dev).Revoked = true; return a.refreshTLS(s, s.SNI) }); e != nil {
		t.Fatal(e)
	}
	a.mu.Lock()
	crl = a.revocations(&a.data.Network)
	a.mu.Unlock()
	r, e := current.VerifyRevocations(crl, "local", uint64(now()))
	if e != nil || len(r.Entries) != 1 || !r.Apply(current, uint64(now())).IsRevoked(dev) {
		t.Fatal(r, e)
	}
	if r.Apply(current, r.Entries[0].Until).IsRevoked(dev) {
		t.Fatal("просроченный отзыв")
	}
	if _, e = Open(a.cfg, "", ""); e != nil {
		t.Fatal("повторное открытие", e)
	}
}

func TestDelegatedRotation(t *testing.T) {
	a, e := Open(config(t), "", "")
	if e != nil {
		t.Fatal(e)
	}
	start(t, a)
	g := grant()
	g.Role = "join"
	link, e := a.issue(g, "", "")
	if e != nil {
		t.Fatal(e)
	}
	b, e := Open(config(t), link, "")
	if e != nil {
		t.Fatal(e)
	}
	start(t, b)
	syncNode := func(n *Node) {
		t.Helper()
		if e := n.syncOnce(t.Context()); e != nil {
			t.Fatal(e)
		}
	}
	syncNode(b)
	act := func(n *Node, op, id string) {
		t.Helper()
		form := url.Values{"id": {id}, "confirm": {"yes"}, "port": {strconv.Itoa(a.cfg.Hub)}, "link": {"12000"}}
		if _, e := n.web.action(op, "", &http.Request{PostForm: form}); e != nil {
			t.Fatal(op, e)
		}
	}
	act(a, "transfer", b.id)
	syncNode(b)
	syncNode(a)
	act(b, "directory", a.id)
	syncNode(a)
	if a.LinkKbps() != 12000 {
		t.Fatal("удалённая подпись каталога")
	}
	before, _ := a.Directory()
	act(b, "rotate-root", b.id)
	syncNode(a)
	after, _ := a.Directory()
	other, _ := b.Directory()
	a.mu.Lock()
	key, e := a.root()
	a.mu.Unlock()
	if e != nil || before.Root != after.Previous || after.Root != other.Root || verifyKey(key) != other.Root {
		t.Fatal("переход главной", e)
	}
	if _, e = os.Stat(b.path("root.key")); !os.IsNotExist(e) {
		t.Fatal("секрет на управляющей")
	}
}

func TestHubRenewal(t *testing.T) {
	c := config(t)
	a, e := Open(c, "", "")
	if e != nil {
		t.Fatal(e)
	}
	m := a.data.Network.member(a.id)
	issue := func(days int64) []byte {
		t.Helper()
		chain, e := (provider.Cert{Name: m.Name, Role: provider.Hub, Rights: 31, Key: m.Key, Start: uint64(now() - 300), End: uint64(now() + days*86400)}).Issue(signing(a.data.Issuer), m.Parent)
		if e != nil {
			t.Fatal(e)
		}
		if e = write(a.path("hub.xsc"), chain); e != nil {
			t.Fatal(e)
		}
		return chain
	}
	early := issue(11)
	a.maintenance()
	trust, _ := a.Directory()
	if !bytes.Equal(early, trust.Chain) {
		t.Fatal("преждевременное продление")
	}
	issue(10)
	b, e := Open(c, "", "")
	if e != nil {
		t.Fatal(e)
	}
	b.maintenance()
	trust, _ = b.Directory()
	if leafEnd(trust.Chain) < uint64(now()+29*86400) {
		t.Fatal("нет упреждающего продления")
	}
}
