package node

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

func checkPanelTabs(t *testing.T, n *Node, active bool) {
	t.Helper()
	w := httptest.NewRecorder()
	n.web.render(w, true, "test", "", "", nil)
	body := w.Body.String()
	if strings.Contains(body, "<script") || !strings.Contains(body, ":target") || !strings.Contains(body, "</html>") {
		t.Fatal("шаблон панели")
	}
	if !active && !strings.Contains(body, "</a> — там отдельный вход") {
		t.Fatal("у ссылки на управляющий сервер нет пояснения об отдельном входе")
	}
	for tab, actions := range map[string][]string{
		"nodes":    {"directory", "transfer"},
		"settings": {"classes", "sni"},
		"down":     {"update", "publish", "replicate", "remove"},
		"expert":   {"rotate", "rotate-root"},
	} {
		_, section, ok := strings.Cut(body, `<section id="`+tab+`" class="tab">`)
		if !ok {
			t.Fatal("нет вкладки", tab)
		}
		section, _, _ = strings.Cut(section, "</section>")
		for _, action := range actions {
			if strings.Contains(section, `name="op" value="`+action+`"`) != active {
				t.Fatal(tab, action, active)
			}
		}
	}
}

func TestPanelPoliciesAndUpdate(t *testing.T) {
	cfg := config(t)
	key := random()
	pub := verifyKey(key)
	cfg.UpdateKey = base64.StdEncoding.EncodeToString(pub[:])
	n, err := Open(cfg, "", "")
	if err != nil {
		t.Fatal(err)
	}
	login := httptest.NewRecorder()
	n.web.startSession(login)
	auth := panelCookie(t, login, "session")
	csrf := panelCSRF(t, panelRequest(n, auth, nil, ""))
	post := func(req *http.Request, code int, want string) {
		t.Helper()
		req.AddCookie(auth)
		w := httptest.NewRecorder()
		n.web.ServeHTTP(w, req)
		if w.Code != code || (code == 303 && w.Header().Get("Location") != want) || (code == 400 && !strings.Contains(w.Body.String(), want)) {
			t.Fatalf("ожидали %d и %q, получили %d %q", code, want, w.Code, w.Header().Get("Location"))
		}
	}
	form := func(values url.Values, code int, want string) {
		t.Helper()
		values.Set("csrf", csrf)
		r := httptest.NewRequest("POST", "https://localhost/", strings.NewReader(values.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		post(r, code, want)
	}
	form(url.Values{"op": {"directory"}, "id": {n.id}, "port": {"443"}, "link": {"1000"}, "disabled": {"yes"}}, 400, "хотя бы один сервер")
	form(url.Values{"op": {"classes"}, "rules": {"udp/0/xlossless"}}, 400, "Проверьте правило")
	form(url.Values{"op": {"classes"}, "rules": {"udp/27015/xlossless\r\ntcp/80/bulk"}}, 303, "/#settings")
	if len(n.TrafficRules()) != 2 {
		t.Fatal("не применены правила")
	}
	form(url.Values{"op": {"sni"}, "names": {"https://Test.Example/, 192.0.2.1"}}, 400, "без IP")
	form(url.Values{"op": {"sni"}, "names": {"https://Test.Example/, edge.example"}}, 303, "/#settings")
	form(url.Values{"op": {"directory"}, "id": {n.id}, "port": {"443"}, "link": {"1000"}}, 303, "/#nodes")
	if n.LinkKbps() != 1000 || n.data.Network.SNI[0] != "test.example" {
		t.Fatal("каталог")
	}
	blob := []byte("test")
	digest := sha256.Sum256(blob)
	manifest := be.AppendUint64([]byte("XSU1\x08s2p-test"), 2)
	manifest = append(manifest, digest[:]...)
	manifest = append(manifest, ed25519.Sign(signing(key), manifest)...)
	upload := func(file []byte, code int, want string) {
		t.Helper()
		var body bytes.Buffer
		m := multipart.NewWriter(&body)
		m.WriteField("csrf", csrf)
		m.WriteField("op", "update")
		for name, data := range map[string][]byte{"object": file, "manifest": manifest} {
			w, err := m.CreateFormFile(name, name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = w.Write(data); err != nil {
				t.Fatal(err)
			}
		}
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", "https://localhost/", &body)
		r.Header.Set("Content-Type", m.FormDataContentType())
		post(r, code, want)
	}
	upload([]byte("wrong"), 400, "не совпадает")
	upload(blob, 303, "/#down")
	got, err := os.ReadFile(n.path(fmt.Sprintf("objects/%x.pub", digest)))
	if err != nil || !bytes.Equal(got, blob) {
		t.Fatal("обновление", err)
	}
	form(url.Values{"op": {"rotate-root"}, "id": {n.id}}, 400, "отклонена")
}
