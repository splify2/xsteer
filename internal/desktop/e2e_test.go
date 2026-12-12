package desktop

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/splify2/xsteer/client"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/hub"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/service"
)

func echo(t *testing.T, dns bool) int {
	conn, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		var buf [4096]byte
		for {
			n, from, e := conn.ReadFrom(buf[:])
			if e != nil {
				return
			}
			if dns {
				if service.Question(buf[:n]) == 0 {
					continue
				}
				buf[2] |= 128
			}
			conn.WriteTo(buf[:n], from)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).Port
}

type stand struct {
	p      Profile
	dir    string
	device [32]byte
	ca     ed25519.PrivateKey
}

func (s stand) approve(t *testing.T, hours int) {
	now := time.Now()
	chain, e := (provider.Cert{Role: provider.Device, Rights: 31, Start: uint64(now.Unix() - 60), End: uint64(now.Add(time.Duration(hours) * time.Hour).Unix()), Key: s.device}).Sign(s.ca)
	if e != nil {
		t.Fatal(e)
	}
	if e = service.Approve(s.dir, s.device, chain, "10.77.0.7/24"); e != nil {
		t.Fatal(e)
	}
}

func local(t *testing.T, modern bool) stand {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	ep := l.Addr().String()
	port := l.Addr().(*net.TCPAddr).Port
	defer l.Close()
	root, ca, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	secret := &conf.Secrets{HasPriv: true}
	rand.Read(secret.Priv[:])
	pk := conf.KeyEncodeURL(Public(secret))
	pin := conf.KeyEncodeURL([32]byte(root))
	dir := t.TempDir()
	var p Profile
	cfg := &conf.Conf{ListenPort: port, Provider: modern, Addr: 0x0a4d0001, AddrPlen: 24}
	if modern {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer test-token" {
				w.WriteHeader(403)
				return
			}
			json.NewEncoder(w).Encode(Network{pin, []Node{{ep, pk}}})
		}))
		defer srv.Close()
		p, e = Import(t.Context(), "xsboot"+strings.TrimPrefix(srv.URL, "https")+"?token=test-token", pin, srv.Client())
		if e != nil {
			t.Fatal(e)
		}
		now := uint64(time.Now().Unix())
		cfg.ServiceDir = dir
		cfg.LosslessPort = echo(t, false)
		cfg.ResolverPort = echo(t, true)
		cfg.Trust.Root = [32]byte(root)
		cfg.Trust.Revoked = [][32]byte{{99}}
		cfg.Trust.Chain, e = (provider.Cert{Role: provider.Hub, Rights: 31, Start: now - 60, End: now + 86400, Key: Public(secret)}).Sign(ca)
	} else {
		p, e = Import(t.Context(), fmt.Sprintf("xs://%s@%s?ip=10.77.0.7/24&pk=%s#legacy", conf.KeyEncodeURL([32]byte{13}), ep, pk), "", nil)
	}
	if e != nil {
		t.Fatal(e)
	}
	_, sec, e := p.Open()
	if e != nil {
		t.Fatal(e)
	}
	device := Public(sec)
	sec.Wipe()
	cfg.Peers = []conf.Peer{{Pub: device, Allowed: []conf.Allowed{{Net: 0x0a4d0007, Mask: 0xffffffff, Plen: 32}}}}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	ready := make(chan struct{}, 2)
	l.Close()
	go func() {
		done <- hub.Run(ctx, hub.Options{Conf: cfg, Sec: secret, NoTUN: true, StreamOnly: true, StreamPort: port, Logf: func(f string, a ...any) {
			if strings.HasPrefix(f, "слушаю ") {
				ready <- struct{}{}
			}
		}})
	}()
	t.Cleanup(func() {
		stop()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
	})
	count := 1
	if modern {
		count++
	}
	for range count {
		select {
		case <-ready:
		case <-time.After(4 * time.Second):
			t.Fatal("хаб не запустился")
		}
	}
	return stand{p, dir, device, ca}
}

func (s stand) register(t *testing.T) Profile {
	if _, e := s.p.Enroll(t.Context()); !errors.Is(e, service.Pending) {
		t.Fatal(e)
	}
	s.approve(t, 1)
	p, e := s.p.Enroll(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	return p
}

func TestРегистрацияИПродление(t *testing.T) {
	s := local(t, true)
	p := s.register(t)
	if p.Policy.Routes != "10.77.0.0/24" {
		t.Fatal(p.Policy)
	}
	if _, e := p.Enroll(t.Context()); !errors.Is(e, service.Pending) {
		t.Fatal(e)
	}
	s.approve(t, 2)
	next, e := p.Enroll(t.Context())
	if e != nil || next.Config == p.Config {
		t.Fatal(e)
	}
	next, e = next.Revocations(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	cfg, sec, e := next.TunnelConfig()
	if e != nil {
		t.Fatal(e)
	}
	defer sec.Wipe()
	if len(cfg.Trust.Revoked) != 1 || cfg.Addr != 0x0a4d0007 || Public(sec) != s.device {
		t.Fatal("настройки после продления")
	}
	blocked, e := next.BlockLocal()
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = blocked.TunnelConfig(); e == nil {
		t.Fatal("отозванный профиль")
	}
}

func TestСтараяСсылка(t *testing.T) {
	p := local(t, false).p
	c, s, e := p.TunnelConfig()
	if e != nil {
		t.Fatal(e)
	}
	defer s.Wipe()
	if _, e = p.SetTransport("quic"); e == nil {
		t.Fatal("QUIC у старого профиля")
	}
	m, e := client.MeasureStream(t.Context(), client.Options{Conf: c, Sec: s})
	if e != nil || m.Sent != m.Received || m.UploadMbps <= 0 {
		t.Fatal(m, e)
	}
}

func TestВсеСлужбы(t *testing.T) {
	st := local(t, true)
	p := st.register(t)
	object := filepath.Join(t.TempDir(), "object")
	if e := os.WriteFile(object, make([]byte, 128<<10), 0600); e != nil {
		t.Fatal(e)
	}
	id, e := service.Publish(st.dir, object)
	if e != nil {
		t.Fatal(e)
	}
	r, e := p.Check(t.Context(), "hub.test", fmt.Sprintf("%x", id), nil)
	if e != nil || len(r.Results) != 6 {
		t.Fatal(e)
	}
	t.Log(r.Text())
	for _, v := range r.Results {
		if v.Status != "Готово" || v.Cipher == "" || v.Mask == 0 {
			t.Error(v)
		}
		if v.Service == "xlossless" && (v.Sent != 12 || v.Received != 12 || v.LossPercent != 0) {
			t.Error(v)
		}
		if (v.Service == "xtun" || v.Service == "xdown") && v.Mbps <= 0 {
			t.Error(v)
		}
	}
	b, e := r.JSON()
	if e != nil {
		t.Fatal(e)
	}
	_, sec, _ := p.Open()
	defer sec.Wipe()
	for _, secret := range []string{"test-token", "PrivateKey", conf.KeyEncode(sec.Priv), "hub.test"} {
		if strings.Contains(string(b)+r.Text(), secret) {
			t.Fatal("утечка в отчёте")
		}
	}
}

func TestПроксиDNS(t *testing.T) {
	p := local(t, true).register(t)
	l, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := l.LocalAddr().String()
	l.Close()
	closeDNS, e := StartDNS(t.Context(), p, nil, addr)
	if e != nil {
		t.Fatal(e)
	}
	defer closeDNS()
	for _, proto := range []string{"udp4", "tcp4"} {
		c, e := net.Dial(proto, addr)
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		q, _ := question("example.test")
		request := q
		if proto == "tcp4" {
			request = append([]byte{0, byte(len(q))}, q...)
		}
		if _, e = c.Write(request); e != nil {
			t.Fatal(e)
		}
		reply := make([]byte, len(request))
		if _, e = io.ReadFull(c, reply); e != nil || !service.Answer(q, reply[len(request)-len(q):]) {
			t.Fatal(e)
		}
	}
}
