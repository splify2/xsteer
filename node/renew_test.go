package node

import (
	"bytes"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/splify2/xsteer/bootstrap"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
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
