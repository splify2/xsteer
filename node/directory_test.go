package node

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/splify2/xsteer/bootstrap"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/transport"
	"github.com/splify2/xsteer/xlink"
)

func TestPublishDirectory(t *testing.T) {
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
	// Отдельная проверка не даёт старой короткой пробе скрыть ошибку
	// нового протокола при обновлении обеих сторон.
	a.mu.Lock()
	net := a.data.Network
	member := net.Members[net.index.members[b.id]]
	dial := xlink.Dialer{Priv: a.data.Private, Exit: member.Key, Trust: a.trust(&net)}
	a.mu.Unlock()
	dial.Carrier, e = transport.NewClientWithCA(member.ServerName, "", net.TLSCA)
	if e != nil {
		t.Fatal(e)
	}
	path := xlink.Path{Key: member.Key, Addr: member.public().Addr, Transport: 1}
	rate, err := dial.MeasureUplink(t.Context(), path)
	if err != nil || rate == 0 {
		t.Fatal("замер отдачи", rate, err)
	}
	t.Log("получено соседом, кбит/с", rate)
	a.measure(t.Context())
	if a.LinkKbps() == 0 {
		t.Fatal("нет пробы")
	}
	edit := func(id, hide string) error {
		_, e := a.web.action("directory", "", &http.Request{PostForm: url.Values{"id": {id}, "port": {"4545"}, "link": {"51200"}, "disabled": {hide}}})
		return e
	}
	if e = edit(b.id, "yes"); e != nil {
		t.Fatal(e)
	}
	if edit(a.id, "yes") == nil {
		t.Fatal("пустой список")
	}
	a.mu.Lock()
	s := a.data.Network.clone()
	a.mu.Unlock()
	if s.validate() != nil {
		t.Fatal("снимок")
	}
	d, e := xlink.Verify(s.Signed, provider.Trust{Root: s.Root}, uint64(now()))
	if e != nil || len(d.Nodes) != 1 || d.End-d.Start != 30*86400 {
		t.Fatal(d, e)
	}
	if e = edit(b.id, ""); e != nil {
		t.Fatal(e)
	}
	trust, raw := a.Directory()
	d, e = xlink.Verify(raw, trust, uint64(now()))
	if e != nil || len(d.Nodes) != 2 || d.Nodes[1].Addr.Port() != 4545 || d.Nodes[1].Rate != 51200 {
		t.Fatal(d, e)
	}
	if err := b.syncOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if b.LinkKbps() != 51200 {
		t.Fatal("не применён ручной предел")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s = a.data.Network.clone()
	a.updateDirectory(&s, time.Now())
	if a.updateDirectory(&s, time.Now().Add(22*provider.Day)) || !a.updateDirectory(&s, time.Now().Add(23*provider.Day)) {
		t.Fatal("срок переподписи")
	}
}

func TestHiddenManagerInvitation(t *testing.T) {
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
	if _, e = a.web.action("directory", "", &http.Request{PostForm: url.Values{"id": {a.id}, "port": {"4545"}, "link": {"0"}, "disabled": {"yes"}}}); e != nil {
		t.Fatal(e)
	}
	if e = b.syncOnce(t.Context()); e != nil {
		t.Fatal(e)
	}
	link, e = a.issue(grant(), "", "")
	if e != nil {
		t.Fatal(e)
	}
	if e = b.syncOnce(t.Context()); e != nil {
		t.Fatal(e)
	}
	if _, e = bootstrap.Import(t.Context(), link, "", nil); e != nil {
		t.Fatal(e)
	}
}
