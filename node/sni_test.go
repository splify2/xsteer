package node

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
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
	if set("secret.local.xst") == nil || set("bad:443") == nil {
		t.Fatal("неверный список")
	}
	if err = set("test.example 192.0.2.9 192.0.2.10"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"test.example", "192.0.2.9", "192.0.2.10"} {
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
			win, err = win.SetSNI("192.0.2.10")
			if err != nil {
				t.Fatal(err)
			}
			p, secret, err := win.Open()
			if err != nil {
				t.Fatal(err)
			}
			secret.Wipe()
			if p.TLSName != "192.0.2.10" || p.SNI != p.TLSName || p.Peers[0].Name != c.Peers[0].Name {
				t.Fatal("свойства профиля Windows")
			}
		}
	}
	if err = set("next.example"); err != nil {
		t.Fatal(err)
	}
	if _, err = n.certificate(&tls.ClientHelloInfo{ServerName: "test.example"}); err == nil {
		t.Fatal("лист не удалён")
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
