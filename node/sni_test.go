package node

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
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
)

func TestPanelSNI(t *testing.T) {
	n, err := Open(config(t), "", "")
	if err != nil {
		t.Fatal(err)
	}
	other, err := Open(config(t), "", "")
	if err != nil {
		t.Fatal(err)
	}
	start(t, n)
	set := func(list string) error {
		_, e := n.web.action("sni", "", &http.Request{PostForm: url.Values{"names": {list}}})
		return e
	}
	if set("192.0.2.9") == nil || set("one") == nil || set("secret.local.xst") == nil || set("bad:443") == nil {
		t.Fatal("неверный список")
	}
	if err = set("test.example, ya.hui"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"test.example", "ya.hui"} {
		g := grant()
		g.SNI = name
		link, err := n.issue(g, "", "")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := bootstrap.Import(t.Context(), link, "", nil)
		if err != nil {
			t.Fatal(name, err)
		}
		c, s, err := conf.Parse(raw, conf.RoleSpoke)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Wipe()
		if c.TLSName != name || c.SNI != name {
			t.Fatal(c.TLSName, c.SNI)
		}
		for _, quic := range []bool{false, true} {
			if err = connect(raw, provider.Link, quic); err != nil {
				t.Fatal(name, quic, err)
			}
			bad := *c
			bad.TLSName = n.cfg.IP
			for _, mask := range []uint16{provider.Link, provider.Tun} {
				conn, err := dialHub(&bad, quic)
				if err != nil {
					t.Fatal("адрес регистрации", err)
				}
				conn.SetDeadline(time.Now().Add(2 * time.Second))
				working, err := noise.Connect(conn, s.Priv, c.Peers[0].Pub, "", c.Trust, noise.Channel{Mask: mask})
				conn.Close()
				if err == nil {
					working.Close()
					t.Fatal("рабочее соединение по IP", mask, quic)
				}
			}
			bad = *c
			bad.TLSCA = other.data.Network.TLSCA
			if conn, err := dialHub(&bad, quic); err == nil {
				conn.Close()
				t.Fatal("чужой корень")
			}
			bad = *c
			bad.TLSName = "absent.example"
			if conn, err := dialHub(&bad, quic); err == nil {
				conn.Close()
				t.Fatal("неизвестный SNI")
			}
			conn, err := dialHub(c, quic)
			if err != nil {
				t.Fatal(err)
			}
			trust := c.Trust
			trust.Names = map[Key]string{c.Peers[0].Pub: "other.local.xst"}
			sess, err := noise.Connect(conn, s.Priv, c.Peers[0].Pub, c.SNI, trust, noise.Channel{Mask: provider.Link})
			conn.Close()
			if err == nil {
				sess.Close()
				t.Fatal("чужое имя")
			}
		}
		if name == "test.example" {
			checkHello(t, c)
			portable, err := invite.Seal(invite.Device, raw, "")
			if err != nil {
				t.Fatal(err)
			}
			win, err := desktop.Import(t.Context(), portable, "", nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = win.SetSNI("absent.example"); err == nil {
				t.Fatal("непроверенный выбор SNI")
			}
			win, err = win.SetSNI("ya.hui")
			if err != nil {
				t.Fatal(err)
			}
			p, secret, err := win.Open()
			if err != nil {
				t.Fatal(err)
			}
			secret.Wipe()
			if p.TLSName != "ya.hui" || p.SNI != p.TLSName || p.Peers[0].Name != c.Peers[0].Name {
				t.Fatal("свойства профиля Windows")
			}
		}
	}
	if err = set("next.example"); err != nil {
		t.Fatal(err)
	}
	if _, err = n.certificate(&tls.ClientHelloInfo{ServerName: "test.example"}); err != nil {
		t.Fatal("лист удалён до окончания переходного периода")
	}
}

func checkHello(t *testing.T, c *conf.Conf) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := transport.NewClientWithCA(c.TLSName, "", c.TLSCA)
	if err != nil {
		t.Fatal(err)
	}
	go func() { client.DialTCP(t.Context(), &net.Dialer{}, ln.Addr().String()) }()
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	var h [5]byte
	if _, err = io.ReadFull(conn, h[:]); err != nil {
		t.Fatal(err)
	}
	hello := make([]byte, be.Uint16(h[3:]))
	if _, err = io.ReadFull(conn, hello); err != nil || !bytes.Contains(hello, []byte(c.SNI)) || bytes.Contains(hello, []byte(".xst")) {
		t.Fatal("неверный ClientHello", err)
	}
}

func TestPrimaryAndDetails(t *testing.T) {
	cfg := config(t)
	cfg.SNI = "YA.hui, test.example"
	n, err := Open(cfg, "", "")
	if err != nil {
		t.Fatal(err)
	}
	start(t, n)
	action := func(op string, v url.Values) error {
		_, err := n.web.action(op, "", &http.Request{PostForm: v})
		return err
	}
	if err = action("primary", url.Values{"primary": {"test.example"}}); err != nil {
		t.Fatal(err)
	}
	if err = action("sni", url.Values{"names": {"ya.hui"}}); err != nil {
		t.Fatal(err)
	}
	if err = action("details", url.Values{"id": {n.id}, "country": {"FI"}, "display_name": {"Хельсинки"}}); err != nil {
		t.Fatal(err)
	}
	if err = action("details", url.Values{"id": {n.id}, "country": {"XX"}}); err == nil {
		t.Fatal("неизвестная страна")
	}
	n.mu.Lock()
	s := n.data.Network.clone()
	n.mu.Unlock()
	if len(s.Retiring) != 1 || s.Retiring[0].Until < now()+7*86400-10 || s.Retiring[0].Name != "test.example" || len(s.SNI) != 1 || s.SNI[0] != "ya.hui" || s.validate() != nil {
		t.Fatal("переходный период")
	}
	s.Members[0].DisplayName = "Подмена"
	if s.validate() == nil {
		t.Fatal("подмена названия")
	}
	g := grant()
	g.Role, g.DisplayName, g.Country = "join", "Амстердам 2", "NL"
	link, err := n.issue(g, "", "")
	if err != nil {
		t.Fatal(err)
	}
	replica, err := Open(config(t), link, "")
	if err != nil {
		t.Fatal(err)
	}
	if m := replica.data.Network.member(replica.id); m.Country != "NL" || m.DisplayName != "Амстердам 2" {
		t.Fatal("приглашение")
	}
	if _, err = replica.certificate(&tls.ClientHelloInfo{}); err == nil {
		t.Fatal("реплика предъявляет лист для IP")
	}
}

func TestNamesPanelHTML(t *testing.T) {
	n, err := Open(config(t), "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = n.web.action("details", "", &http.Request{PostForm: url.Values{"id": {n.id}, "country": {"FI"}, "display_name": {"Хельсинки"}}}); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	n.web.render(w, true, "csrf", "", "", url.Values{"edit": {n.id}})
	for _, want := range []string{"data:font/woff2;base64,d09GMg", "unicode-range:U+1F1E6-1F1FF", "🇫🇮 Хельсинки", "🇫🇮 Финляндия", `value="FI" selected`, "Адрес для первого подключения", "Имена для работы", "CC BY 4.0", "</html>"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Error(want)
		}
	}
}

func TestNewPrimaryAndGraceEnd(t *testing.T) {
	cfg := config(t)
	cfg.SNI = "one.example two.example three.example"
	n, err := Open(cfg, "", "")
	if err != nil {
		t.Fatal(err)
	}
	start(t, n)
	var choices []*conf.Conf
	for _, name := range []string{"one.example", "three.example"} {
		g := grant()
		g.SNI = name
		link, err := n.issue(g, "", "")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := bootstrap.Import(t.Context(), link, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		c, key, err := conf.Parse(raw, conf.RoleSpoke)
		if err != nil {
			t.Fatal(err)
		}
		key.Wipe()
		choices = append(choices, c)
	}
	if _, err = n.web.action("primary", "", &http.Request{PostForm: url.Values{"primary": {"two.example"}}}); err != nil {
		t.Fatal(err)
	}
	_, raw := n.Directory()
	for i, want := range []string{"two.example", "three.example"} {
		c := choices[i]
		next, _, err := c.WithDirectory(raw, c.Trust)
		if err != nil || next.SNI != want || next.TLSName != want {
			t.Fatal("смена основного", i, err)
		}
	}
	err = n.change("тест", "Окончание перехода", "", func(s *Network) error {
		names := []string{"two.example"}
		if err := s.retire(names, 7); err != nil {
			return err
		}
		for i := range s.Retiring {
			s.Retiring[i].Until = now() - 1
		}
		return n.refreshTLS(s, names)
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = n.certificate(&tls.ClientHelloInfo{ServerName: "one.example"}); err == nil {
		t.Fatal("старое имя действует после срока")
	}
	_, raw = n.Directory()
	c := choices[1]
	if next, _, err := c.WithDirectory(raw, c.Trust); err != nil || next.SNI != "two.example" {
		t.Fatal("удалено выбранное имя", err)
	}
}
