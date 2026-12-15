package node

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/letsencrypt/pebble/v2/ca"
	"github.com/letsencrypt/pebble/v2/db"
	"github.com/letsencrypt/pebble/v2/va"
	"github.com/letsencrypt/pebble/v2/wfe"
	"github.com/splify2/xsteer/bootstrap"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/invite"
	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/service"
	"github.com/splify2/xsteer/transport"
)

func config(t *testing.T) Config {
	t.Helper()
	var ports []int
	// Нода слушает на всех интерфейсах. Для хаба нужен один порт,
	// свободный и для потока TCP, и для QUIC.
	for range 32 {
		l, e := net.Listen("tcp", ":0")
		if e != nil {
			t.Fatal(e)
		}
		port := l.Addr().(*net.TCPAddr).Port
		if len(ports) == 2 {
			udp, err := net.ListenPacket("udp", fmt.Sprintf(":%d", port))
			if err != nil {
				l.Close()
				continue
			}
			defer udp.Close()
		}
		defer l.Close()
		ports = append(ports, port)
		if len(ports) == 3 {
			break
		}
	}
	if len(ports) != 3 {
		t.Fatal("нет общего порта для TCP и QUIC")
	}
	// Тесты не должны менять маршруты и nftables даже на хосте с NET_ADMIN.
	return Config{Egress: "off", Dir: t.TempDir(), IP: "127.0.0.1", HTTP: ports[0], HTTPS: ports[1], Hub: ports[2], Directory: "off"}
}
func start(t *testing.T, n *Node) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- n.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if e := <-done; e != nil {
			t.Error(e)
		}
	})
	wait(t, func() bool {
		c, e := net.DialTimeout("tcp", n.cfg.address(n.cfg.Hub).String(), 100*time.Millisecond)
		if e == nil {
			c.Close()
		}
		return e == nil
	})
}
func wait(t *testing.T, f func() bool) {
	t.Helper()
	for range 200 {
		if f() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("тайм-аут")
}
func pebble(t *testing.T, n *Node) *x509.Certificate {
	t.Setenv("PEBBLE_VA_NOSLEEP", "1")
	t.Setenv("PEBBLE_WFE_NONCEREJECT", "0")
	logger := log.New(io.Discard, "", 0)
	store := db.NewMemoryStore()
	authority := ca.New(logger, store, "", "ecdsa", 0, 1, map[string]ca.Profile{"shortlived": {Description: "тест", ValidityPeriod: 160 * 3600}})
	validation := va.New(logger, n.cfg.HTTP, 0, false, "", store)
	front := wfe.New(logger, store, validation, authority, []string{"pebble.local"}, false, false, 0, 0)
	server := httptest.NewTLSServer(front.Handler())
	t.Cleanup(server.Close)
	n.tls.cfg.Directory = server.URL + wfe.DirectoryPath
	n.tls.client = server.Client()
	n.cfg.Directory = n.tls.cfg.Directory
	start(t, n)
	wait(t, func() bool { return n.tls.pin() == (Key{}) || strings.HasPrefix(n.tls.describe(), "ACME") })
	if n.tls.pin() != (Key{}) {
		if e := n.tls.obtain(t.Context()); e != nil {
			t.Fatal(e)
		}
	}
	return authority.GetRootCert(0).Cert
}
func dial(profile []byte, mask uint16) error { return connect(profile, mask, false) }
func dialHub(c *conf.Conf, quic bool) (net.Conn, error) {
	carrier, e := transport.NewClientWithCA(c.TLSName, c.TLSCAFile, c.TLSCA)
	if e != nil {
		return nil, e
	}
	h := c.Peers[0]
	endpoint := net.JoinHostPort(h.Endpoint, strconv.Itoa(h.EndpointPort))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if quic {
		return carrier.DialQUIC(ctx, endpoint, nil, 0)
	}
	return carrier.DialTCP(ctx, &net.Dialer{}, endpoint)
}
func connect(profile []byte, mask uint16, quic bool) error {
	c, k, e := conf.Parse(profile, conf.RoleSpoke)
	if e != nil {
		return e
	}
	defer k.Wipe()
	h := c.Peers[0]
	nc, e := dialHub(c, quic)
	if e != nil {
		return e
	}
	defer nc.Close()
	s, e := noise.Connect(nc, k.Priv, h.Pub, "", c.Trust, noise.Channel{Mask: mask})
	if e != nil {
		return e
	}
	defer s.Close()
	nc.SetDeadline(time.Now().Add(2 * time.Second))
	if mask == provider.Link {
		_, e = service.Revocations(s, c.Trust)
	}
	return e
}
func grant() Grant {
	return Grant{Role: "device", Label: "Ноутбук", Limit: 3, Until: now() + 3600, Rights: 3}
}
func TestNode(t *testing.T) {
	for _, public := range []bool{false, true} {
		t.Run(fmt.Sprint(public), func(t *testing.T) {
			n, e := Open(config(t), "", "")
			if e != nil {
				t.Fatal(e)
			}
			var pool *x509.CertPool
			var cert *x509.Certificate
			if public {
				if err := n.change("test", "sni", "", func(s *Network) error { k, _ := n.root(); return s.reissue(k, []string{"test.example"}) }); err != nil {
					t.Fatal(err)
				}
				cert = pebble(t, n)
				pool = x509.NewCertPool()
				pool.AddCert(cert)
				prev, _ := n.tls.get(nil)
				if e = n.tls.obtain(t.Context()); e != nil {
					t.Fatal(e)
				}
				next, _ := n.tls.get(nil)
				if bytes.Equal(prev.Certificate[0], next.Certificate[0]) {
					t.Fatal("нет продления")
				}
			} else {
				start(t, n)
			}
			link, e := n.issue(grant(), "", "")
			if e != nil {
				t.Fatal(e)
			}
			profile, e := bootstrap.Import(t.Context(), link, "", pool)
			if e != nil {
				t.Fatal(e)
			}
			for _, mask := range []uint16{provider.Link, provider.Tun} {
				if e = dial(profile, mask); e != nil {
					t.Fatal(e)
				}
			}
			if e = connect(profile, provider.Link, true); e != nil {
				t.Fatal("QUIC", e)
			}
			cli := os.Getenv("STEER_XNODE_TEST")
			file := filepath.Join(t.TempDir(), "steer.conf")
			if cli != "" {
				cmd := exec.Command(cli, "xsteer-bootstrap", file)
				cmd.Stdin = strings.NewReader(link + "\n")
				if public {
					path := filepath.Join(t.TempDir(), "ca.pem")
					os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0600)
					cmd.Env = append(os.Environ(), "XSTEER_CA_FILE="+path)
				}
				if b, e := cmd.CombinedOutput(); e != nil {
					t.Fatalf("steer %v %s", e, b)
				}
				if b, e := os.ReadFile(file); e != nil || !bytes.Contains(b, []byte("# XToken Ноутбук")) {
					t.Fatal("нет метки в профиле steer")
				}
				checkPackets(t, n, profile, file)
				quic, err := os.ReadFile(file)
				if err != nil || !bytes.Contains(quic, []byte("Transport = quic")) {
					t.Fatal("нет транспорта в профиле C")
				}
				tcp := bytes.Replace(quic, []byte("Transport = quic"), []byte("Transport = tcp"), 1)
				if err = os.WriteFile(file+".tcp", tcp, 0600); err != nil {
					t.Fatal(err)
				}
				if b, err := exec.Command(cli, "xsteer-revocations", file+".tcp", file+".tcpsync").CombinedOutput(); err != nil {
					t.Fatalf("steer TCP %v %s", err, b)
				}
				foreign, err := Open(config(t), "", "")
				if err != nil {
					t.Fatal(err)
				}
				for _, body := range [][]byte{tcp, quic} {
					for _, field := range []string{"SNI", "Endpoint", "TLSCA"} {
						lines := bytes.Split(body, []byte("\n"))
						replaced := false
						for i, line := range lines {
							if bytes.HasPrefix(line, []byte(field+" = ")) {
								value := "missing.example"
								if field == "Endpoint" {
									value = "other.local.xst"
								}
								if field == "TLSCA" {
									value = base64.StdEncoding.EncodeToString(foreign.data.Network.TLSCA)
								}
								lines[i] = []byte(field + " = " + value)
								replaced = true
							}
						}
						if !replaced {
							t.Fatal("нет поля", field)
						}
						if err = os.WriteFile(file+".bad", bytes.Join(lines, []byte("\n")), 0600); err != nil {
							t.Fatal(err)
						}
						if exec.Command(cli, "xsteer-revocations", file+".bad", file+".bad-out").Run() == nil {
							t.Fatal("steer принял подмену", field)
						}
					}
				}
				cmd = exec.Command(cli, "xsteer-link", file)
				cmd.Env = append(os.Environ(), "XSTEER_PIN=74825916")
				fromC, e := cmd.Output()
				if e != nil {
					t.Fatal("экспорт C", e)
				}
				imported, e := bootstrap.Import(t.Context(), strings.TrimSpace(string(fromC)), "74825916", nil)
				if e != nil || dial(imported, provider.Link) != nil {
					t.Fatal("профиль C в Go", e)
				}
				fromGo, e := invite.Seal(invite.Device, profile, "74825916")
				if e != nil {
					t.Fatal(e)
				}
				cmd = exec.Command(cli, "xsteer-bootstrap", file+".go")
				cmd.Env = append(os.Environ(), "XSTEER_PIN=74825916")
				cmd.Stdin = strings.NewReader(fromGo + "\n")
				if e = cmd.Run(); e != nil {
					t.Fatal("профиль Go в C", e)
				}
				if b, e := exec.Command(cli, "xsteer-revocations", file, file+".sync").CombinedOutput(); e != nil {
					t.Fatalf("xlink %v %s", e, b)
				}
			}
			if e = n.change("тест", "отзыв", "", func(s *Network) error { s.Tokens[0].Revoked = true; return nil }); e != nil {
				t.Fatal(e)
			}
			if _, e = bootstrap.Import(t.Context(), link, "", pool); e == nil {
				t.Fatal("повторный bootstrap")
			}
			if dial(profile, provider.Tun) == nil || dial(profile, provider.Link) == nil {
				t.Fatal("отозванный профиль")
			}
			if cli != "" && exec.Command(cli, "xsteer-revocations", file, file+".after").Run() == nil {
				t.Fatal("steer после отзыва")
			}
			if _, e = Open(n.cfg, "", ""); e != nil {
				t.Fatal(e)
			}
		})
	}
}
func TestLimit(t *testing.T) {
	n, e := Open(config(t), "", "")
	if e != nil {
		t.Fatal(e)
	}
	g := grant()
	g.Limit = 1
	link, e := n.issue(g, "", "")
	if e != nil {
		t.Fatal(e)
	}
	start(t, n)
	var wg sync.WaitGroup
	var successes atomic.Int32
	for range 5 {
		wg.Go(func() {
			if _, e := bootstrap.Import(t.Context(), link, "", nil); e == nil {
				successes.Add(1)
			}
		})
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatal(successes.Load())
	}
	b, _ := os.ReadFile(n.path("state.json"))
	if bytes.Contains(b, []byte(link)) {
		t.Fatal("ссылка на диске")
	}
}
func TestJoin(t *testing.T) {
	a, e := Open(config(t), "", "")
	if e != nil {
		t.Fatal(e)
	}
	start(t, a)
	g := grant()
	g.Role = "join"
	join, e := a.issue(g, "", "")
	if e != nil {
		t.Fatal(e)
	}
	b, e := Open(config(t), join, "")
	if e != nil {
		t.Fatal(e)
	}
	start(t, b)
	source := a.path("blob")
	if e = os.WriteFile(source, []byte("hello"), 0600); e != nil {
		t.Fatal(e)
	}
	hash, e := service.Publish(a.path("objects"), source)
	if e != nil {
		t.Fatal(e)
	}
	if e = a.replicate(fmt.Sprintf("%x", hash), b.id, ""); e != nil {
		t.Fatal("реплика", e)
	}
	checkPanelTabs(t, a, true)
	checkPanelTabs(t, b, false)
	if data, e := os.ReadFile(b.path(fmt.Sprintf("objects/%x.pub", hash))); e != nil || string(data) != "hello" {
		t.Fatal(e)
	}
	link, e := a.issue(grant(), "", "")
	if e != nil {
		t.Fatal(e)
	}
	profile, e := bootstrap.Import(t.Context(), link, "", nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = b.syncOnce(t.Context()); e != nil {
		t.Fatal(e)
	}
	c, k, e := conf.Parse(profile, conf.RoleSpoke)
	if e != nil {
		t.Fatal(e)
	}
	// На домашнем узле публикации больше нет. Выбор копии возможен
	// только по проверенному каталогу, без права xdown у устройства.
	if err := os.Remove(a.path(fmt.Sprintf("objects/%x.pub", hash))); err != nil {
		t.Fatal(err)
	}
	if e = service.Down(t.Context(), c, k, fmt.Sprintf("%x", hash), source+".via-mirror", service.Options{}); e != nil {
		t.Fatal("гостевая копия", e)
	}
	if _, err := service.Sources(c, k, true); err == nil {
		t.Fatal("нет права xdown")
	}
	bad := *c
	bad.SignedNodes = bytes.Clone(c.SignedNodes)
	bad.SignedNodes[len(bad.SignedNodes)-1] ^= 1
	if _, err := service.Sources(&bad, k, false); err == nil {
		t.Fatal("принята подмена каталога")
	}
	b.mu.Lock()
	c.Peers[0].Pub = pub(b.data.Private)
	c.Peers[0].Name = b.data.Network.member(b.id).Name
	b.mu.Unlock()
	c.Peers[0].EndpointPort = b.cfg.Hub
	cfg, _ := conf.Render(c, k)
	if e = dial([]byte(cfg), provider.Link); e != nil {
		t.Fatal(e)
	}
	if e = a.change("тест", "отзыв", "", func(s *Network) error { s.Tokens[1].Revoked = true; return nil }); e != nil {
		t.Fatal(e)
	}
	if dial([]byte(cfg), provider.Link) == nil {
		t.Fatal("пропущен отзыв на второй ноде")
	}
	restricted := grant()
	restricted.Nodes = []string{b.id}
	private, e := a.issue(restricted, "", "")
	if e != nil {
		t.Fatal(e)
	}
	second, e := bootstrap.Import(t.Context(), private, "", nil)
	if e != nil || dial(second, provider.Tun) != nil {
		t.Fatal("регистрация только на второй ноде", e)
	}
	if _, e = a.web.action("transfer", "", &http.Request{PostForm: url.Values{"confirm": {"yes"}, "id": {b.id}}}); e != nil {
		t.Fatal(e)
	}
	if e = b.syncOnce(t.Context()); e != nil {
		t.Fatal(e)
	}
	if _, e = a.issue(grant(), "", ""); e == nil {
		t.Fatal("две управляющие ноды")
	}
	issued, e := b.issue(grant(), "", "")
	if e != nil {
		t.Fatal(e)
	}
	_, body, e := invite.Open(issued, "")
	if e != nil {
		t.Fatal(e)
	}
	target, e := invite.ParseTarget(body)
	if e != nil || target.Address != a.cfg.address(a.cfg.HTTPS) {
		t.Fatal("адрес после передачи управления", e)
	}
	if _, e = b.web.action("details", "", &http.Request{PostForm: url.Values{"id": {a.id}, "country": {"DE"}, "display_name": {"Берлин"}}}); e != nil {
		t.Fatal("название через главную", e)
	}
	if e = a.syncOnce(t.Context()); e != nil {
		t.Fatal(e)
	}
	a.mu.Lock()
	title := a.data.Network.member(a.id).DisplayName
	a.mu.Unlock()
	if title != "Берлин" {
		t.Fatal("изменение не получено")
	}
	if _, e = b.web.action("rotate", "", &http.Request{PostForm: url.Values{"confirm": {"yes"}}}); e != nil {
		t.Fatal("ротация через главную", e)
	}
	if _, e = b.web.action("sni", "", &http.Request{PostForm: url.Values{"names": {"rotate.example"}}}); e != nil {
		t.Fatal("перевыпуск через главную ноду", e)
	}
	if e = a.syncOnce(t.Context()); e != nil {
		t.Fatal(e)
	}
	if _, e = a.certificate(&tls.ClientHelloInfo{ServerName: "rotate.example"}); e != nil {
		t.Fatal(e)
	}
	again, e := bootstrap.Import(t.Context(), private, "", nil)
	if e != nil || dial(again, provider.Tun) != nil {
		t.Fatal("приглашение до смены управления", e)
	}
	join, e = b.issue(g, "", "")
	if e != nil {
		t.Fatal(e)
	}
	third, e := Open(config(t), join, "")
	if e != nil {
		t.Fatal("делегирование подписи главной ноде", e)
	}
	if third.data.Network.Manager != b.id || third.data.Network.Main != a.id {
		t.Fatal("перепутаны роли нод")
	}

}
func TestPanel(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	n, e := Open(config(t), "", "")
	log.SetOutput(old)
	if e != nil {
		t.Fatal(e)
	}
	parts := strings.Fields(buf.String())
	password := parts[len(parts)-1]
	req := func(v url.Values, c *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "https://localhost/", nil)
		if v != nil {
			r = httptest.NewRequest("POST", "https://localhost/", strings.NewReader(v.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if c != nil {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		n.web.ServeHTTP(w, r)
		return w
	}
	first := req(nil, nil)
	cookie := first.Result().Cookies()[0]
	login := url.Values{"op": {"login"}, "password": {password}}
	if req(login, cookie).Code != 403 {
		t.Fatal("нет CSRF")
	}
	login.Set("csrf", cookie.Value)
	res := req(login, cookie)
	if res.Code != 303 {
		t.Fatal(res.Code)
	}
	auth := res.Result().Cookies()[0]
	page := req(nil, auth).Body.String()
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page)
	if len(csrf) != 2 || !strings.Contains(page, "</html>") {
		t.Fatal("шаблон панели")
	}
	v := url.Values{"op": {"issue"}, "label": {"тест"}, "csrf": {csrf[1]}, "role": {"device"}, "days": {"2"}, "limit": {"1"}, "rights": {"1", "2"}}
	result := req(v, auth)
	if result.Code != 200 || !strings.Contains(result.Body.String(), "data:image/png;base64,") || !strings.Contains(result.Body.String(), "</html>") {
		t.Fatal("выдача и QR", result.Code)
	}
	// Получаем приглашение именно из HTML и проверяем фактический доступ.
	href := regexp.MustCompile(`<textarea readonly[^>]*>([^<]+)</textarea>`).FindStringSubmatch(result.Body.String())
	if len(href) != 2 {
		t.Fatal("нет ссылки")
	}
	start(t, n)
	profile, e := bootstrap.Import(t.Context(), href[1], "", nil)
	if e != nil || dial(profile, provider.Tun) != nil {
		t.Fatal("приглашение из панели", e)
	}
	act := func(op, id string, confirm bool) int {
		form := url.Values{"op": {op}, "id": {id}, "csrf": {csrf[1]}}
		if confirm {
			form.Set("confirm", "yes")
		}
		return req(form, auth).Code
	}
	n.mu.Lock()
	tokenID := n.data.Network.Tokens[0].ID
	issuer := n.data.Issuer
	n.mu.Unlock()
	if act("rotate", n.id, false) != 400 || act("rotate", n.id, true) != 303 {
		t.Fatal("подтверждение ротации")
	}
	n.mu.Lock()
	same := n.data.Issuer == issuer
	n.mu.Unlock()
	if same || dial(profile, provider.Link) != nil {
		t.Fatal("старая цепочка после ротации")
	}
	if act("revoke", tokenID, false) != 303 || dial(profile, provider.Link) == nil {
		t.Fatal("отзыв токена из панели")
	}
	summary := req(nil, auth).Body.String()
	if !strings.Contains(summary, "Доступ закрыт") || !strings.Contains(summary, "</html>") || strings.Contains(summary, href[1]) {
		t.Fatal("повторный показ секрета или статус доступа")
	}
	raw, e := os.ReadFile(n.path("state.json"))
	if e != nil || bytes.Contains(raw, []byte("192.0.2.1")) || bytes.Contains(raw, []byte(password)) {
		t.Fatal("пароль или адрес источника на диске")
	}
	change := url.Values{"csrf": {csrf[1]}, "op": {"password"}, "password": {password}, "new": {"проверочный пароль нового администратора"}}
	if req(change, auth).Code != 303 || !strings.Contains(req(nil, auth).Body.String(), "Вход администратора") {
		t.Fatal("сеанс после смены пароля")
	}
}

func TestApprovalAndPin(t *testing.T) {
	n, e := Open(config(t), "", "")
	if e != nil {
		t.Fatal(e)
	}
	start(t, n)
	g := grant()
	g.Role = "request"
	link, e := n.issue(g, "852741", "")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = bootstrap.Import(t.Context(), link, "123456", nil); e == nil {
		t.Fatal("чужой PIN")
	}
	_, b, _ := invite.Open(link, "852741")
	target, _ := invite.ParseTarget(b)
	target.Pin[4] ^= 1
	if _, e = bootstrap.Post(t.Context(), target, "/v2/bootstrap", make([]byte, 32), nil); e == nil {
		t.Fatal("чужое закрепление")
	}
	body, e := bootstrap.Import(t.Context(), link, "852741", nil)
	if !errors.Is(e, service.Pending) {
		t.Fatal(e)
	}
	c, k, e := conf.Parse(body, conf.RoleSpoke)
	if e != nil || len(c.Trust.Chain) != 0 {
		t.Fatal("профиль заявки", e)
	}
	key := pub(k.Priv)
	if _, e = n.web.action("approve", "", &http.Request{PostForm: url.Values{"id": {id(key)}}}); e != nil {
		t.Fatal(e)
	}
	nc, e := dialHub(c, false)
	if e != nil {
		t.Fatal(e)
	}
	defer nc.Close()
	x, e := noise.Connect(nc, k.Priv, c.Peers[0].Pub, "", c.Trust, noise.Channel{Mode: 1, Mask: provider.Link})
	if e != nil {
		t.Fatal(e)
	}
	defer x.Close()
	c.Trust.Chain, _, e = service.Enroll(x, c.Trust, key, uint64(now()))
	if e != nil {
		t.Fatal(e)
	}
	profile, _ := conf.Render(c, k)
	if dial([]byte(profile), provider.Tun) != nil {
		t.Fatal("после одобрения")
	}
	if _, e = n.web.action("ban", "", &http.Request{PostForm: url.Values{"id": {id(key)}}}); e != nil {
		t.Fatal(e)
	}
	if dial([]byte(profile), provider.Tun) == nil {
		t.Fatal("после отзыва устройства")
	}
}

func TestSettingsOnly(t *testing.T) {
	n, e := Open(config(t), "", "")
	if e != nil {
		t.Fatal(e)
	}
	start(t, n)
	g := grant()
	g.Role = "config"
	link, e := n.issue(g, "", "")
	if e != nil {
		t.Fatal(e)
	}
	b, e := bootstrap.Import(t.Context(), link, "", nil)
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Contains(b, []byte("ProviderRoot")) || bytes.Contains(b, []byte("Certificate")) {
		t.Fatal("неверный гостевой профиль")
	}
	if cli := os.Getenv("STEER_XNODE_TEST"); cli != "" {
		file := filepath.Join(t.TempDir(), "guest.conf")
		cmd := exec.Command(cli, "xsteer-bootstrap", file)
		cmd.Stdin = strings.NewReader(link + "\n")
		if e = cmd.Run(); e != nil {
			t.Fatal(e)
		}
		data, e := os.ReadFile(file)
		if e != nil || !bytes.Contains(data, []byte("ProviderRoot")) || bytes.Contains(data, []byte("Certificate")) {
			t.Fatal("гостевой профиль steer")
		}
	}
	// Загружаем через обработчик панели и получаем как гость по xdown.
	var form bytes.Buffer
	w := multipart.NewWriter(&form)
	file, e := w.CreateFormFile("object", "message.txt")
	if e != nil {
		t.Fatal(e)
	}
	const text = "публикация для гостя"
	if _, e = io.WriteString(file, text); e != nil {
		t.Fatal(e)
	}
	if e = w.Close(); e != nil {
		t.Fatal(e)
	}
	req := httptest.NewRequest("POST", "https://localhost/", &form)
	req.Header.Set("Content-Type", w.FormDataContentType())
	if e = req.ParseMultipartForm(1 << 20); e != nil {
		t.Fatal(e)
	}
	defer req.MultipartForm.RemoveAll()
	if _, e = n.web.action("publish", "", req); e != nil {
		t.Fatal(e)
	}
	digest := sha256.Sum256([]byte(text))
	c, k, e := conf.Parse(b, conf.RoleSpoke)
	if e != nil {
		t.Fatal(e)
	}
	defer k.Wipe()
	receive := func(path string) error {
		nc, err := dialHub(c, false)
		if err != nil {
			return err
		}
		defer nc.Close()
		sess, err := noise.Connect(nc, k.Priv, c.Peers[0].Pub, "", c.Trust, noise.Channel{Mode: 2, Mask: provider.Down})
		if err != nil {
			return err
		}
		defer sess.Close()
		nc.SetDeadline(time.Now().Add(2 * time.Second))
		return service.Download(sess, digest, path)
	}
	fileName := filepath.Join(t.TempDir(), "получено")
	if e = receive(fileName); e != nil {
		t.Fatal(e)
	}
	if raw, err := os.ReadFile(fileName); err != nil || string(raw) != text {
		t.Fatal("данные публикации")
	}
	if _, e = n.web.action("remove", "", &http.Request{PostForm: url.Values{"id": {fmt.Sprintf("%x", digest)}}}); e != nil || receive(fileName+".2") == nil {
		t.Fatal("удаление публикации", e)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.data.Network.Devices) > 0 {
		t.Fatal("выдан лишний сертификат")
	}
}
func TestTelemetry(t *testing.T) {
	n, e := Open(config(t), "", "")
	if e != nil {
		t.Fatal(e)
	}
	start(t, n)
	link, e := n.issue(grant(), "", "")
	if e != nil {
		t.Fatal(e)
	}
	b, e := bootstrap.Import(t.Context(), link, "", nil)
	if e != nil {
		t.Fatal(e)
	}
	c, k, e := conf.Parse(b, conf.RoleSpoke)
	if e != nil {
		t.Fatal(e)
	}
	nc, e := dialHub(c, false)
	if e != nil {
		t.Fatal(e)
	}
	defer nc.Close()
	x, e := noise.Connect(nc, k.Priv, c.Peers[0].Pub, "", c.Trust, noise.Channel{Mask: provider.Link})
	if e != nil {
		t.Fatal(e)
	}
	defer x.Close()
	nc.SetDeadline(time.Now().Add(2 * time.Second))
	msg := make([]byte, 72)
	be.PutUint32(msg[24:], 768)
	be.PutUint32(msg[28:], 14250)
	be.PutUint32(msg[40:], 1)
	be.PutUint32(msg[44:], 95)
	if e = x.Write(7, 1, msg); e != nil {
		t.Fatal(e)
	}
	f, r, e := x.Read()
	if e != nil || f.Op != 8 || !bytes.Equal(r[72:], c.SignedNodes) {
		t.Fatal("ответ на отчёт", e)
	}
	x.Write(4, 1, nil)
	n.mu.Lock()
	defer n.mu.Unlock()
	m := n.stats[n.id]
	if m.Slow != 1 || m.Confidence != 95 || m.Rate != 768 || m.RTT != 14250 || m.Measured == 0 {
		t.Fatal(m)
	}
}
func TestTOTP(t *testing.T) {
	c := config(t)
	c.TOTP = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	n, e := Open(c, "", "")
	if e != nil {
		t.Fatal(e)
	}
	if n.web.totp("") || n.web.totp("bad") {
		t.Fatal("код не проверен")
	}
	if !n.web.checkTOTP("287082", 1) || n.web.checkTOTP("287082", 1) {
		t.Fatal("вектор RFC 6238 или повтор")
	}
}

func TestManualRecovery(t *testing.T) {
	a, e := Open(config(t), "", "")
	if e != nil {
		t.Fatal(e)
	}
	g := grant()
	g.Role = "join"
	var b *Node
	cfg := config(t)
	if !t.Run("получение последнего снимка", func(t *testing.T) {
		start(t, a)
		link, err := a.issue(g, "", "")
		if err != nil {
			t.Fatal(err)
		}
		b, err = Open(cfg, link, "")
		if err != nil {
			t.Fatal(err)
		}
		if b.promote(b.id, "") == nil {
			t.Fatal("назначение до синхронизации")
		}
		if b.syncOnce(t.Context()) != nil || b.promote(b.id, "") == nil {
			t.Fatal("назначение при живой управляющей")
		}
	}) {
		t.FailNow()
	}
	// К этому моменту подчинённый тест остановил управляющую ноду.
	if b.syncOnce(t.Context()) == nil {
		t.Fatal("ожидалась потеря связи")
	}
	b.lastSync = time.Now().Add(-2 * time.Minute)
	r := &http.Request{PostForm: url.Values{"id": {b.id}}}
	if _, e := b.web.action("promote", "", r); e == nil {
		t.Error("назначение без подтверждения")
	}
	r.PostForm.Set("confirm", "yes")
	if _, e := b.web.action("promote", "", r); e != nil {
		t.Error(e)
	}
	reopened, e := Open(b.cfg, "", "")
	if e != nil || reopened.data.Network.Manager != b.id || reopened.data.Network.Main != a.id {
		t.Error("потеря ручного назначения")
	}
}

func TestACMEFailure(t *testing.T) {
	unavailable := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) }))
	defer unavailable.Close()
	cfg := config(t)
	cfg.Directory = unavailable.URL + "/directory"
	n, e := Open(cfg, "", "")
	if e != nil {
		t.Fatal(e)
	}
	n.tls.client = unavailable.Client()
	start(t, n)
	wait(t, func() bool { return strings.HasPrefix(n.tls.describe(), "ACME") })
	if n.tls.pin() == (Key{}) || !strings.Contains(n.tls.describe(), "самоподписанный") {
		t.Fatal("нет резервного сертификата")
	}
	link, e := n.issue(grant(), "", "")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = bootstrap.Import(t.Context(), link, "", nil); e != nil {
		t.Fatal(e)
	}
}

func TestBootstrapBeforeACME(t *testing.T) {
	n, err := Open(config(t), "", "")
	if err != nil {
		t.Fatal(err)
	}
	g := grant()
	g.Limit = 1
	link, err := n.issue(g, "", "")
	if err != nil {
		t.Fatal(err)
	}
	cLink, err := n.issue(g, "", "")
	if err != nil {
		t.Fatal(err)
	}
	pin := n.tls.pin()
	root := pebble(t, n)
	if cli := os.Getenv("STEER_XNODE_TEST"); cli != "" {
		path := filepath.Join(t.TempDir(), "ca.pem")
		if err = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}), 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(cli, "xsteer-bootstrap", path+".conf")
		cmd.Stdin = strings.NewReader(cLink + "\n")
		cmd.Env = append(os.Environ(), "XSTEER_CA_FILE="+path)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("bootstrap steer после ACME %v %s", err, out)
		}
	}
	if pin == (Key{}) || n.tls.pin() != (Key{}) {
		t.Fatal("не произошла смена сертификата")
	}
	if _, err := bootstrap.Import(t.Context(), link, "", x509.NewCertPool()); err != bootstrap.ErrCertificate {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if _, err := bootstrap.Import(t.Context(), link, "", roots); err != nil {
		t.Fatal(err)
	}
	if _, err := bootstrap.Import(t.Context(), link, "", roots); err != bootstrap.ErrToken {
		t.Fatal(err)
	}
	certs, err := certificates(n.cfg)
	if err != nil || sha256.Sum256(certs.fallback.Certificate[0]) != pin {
		t.Fatal("утрачен резервный сертификат")
	}
}
