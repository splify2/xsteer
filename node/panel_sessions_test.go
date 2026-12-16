package node

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func panelRequest(n *Node, c *http.Cookie, form url.Values, origin string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "https://localhost/", nil)
	if form != nil {
		r = httptest.NewRequest("POST", "https://localhost/", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", origin)
	}
	if c != nil {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	n.web.ServeHTTP(w, r)
	return w
}

func panelCSRF(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	match := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
	if len(match) != 2 {
		t.Fatal("в форме нет CSRF", w.Code)
	}
	return match[1]
}

func panelCookie(t *testing.T, w *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name == "__Host-"+name {
			if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" {
				t.Fatal("атрибуты cookie", name)
			}
			return c
		}
	}
	t.Fatal("нет cookie", name, w.Code)
	return nil
}

func panelLogin(t *testing.T, n *Node, password string) *http.Cookie {
	t.Helper()
	form := panelRequest(n, nil, nil, "")
	login := url.Values{"op": {"login"}, "password": {password}, "csrf": {panelCSRF(t, form)}}
	w := panelRequest(n, panelCookie(t, form, "login"), login, "https://localhost")
	if w.Code != 303 || panelCookie(t, w, "login").MaxAge >= 0 {
		t.Fatal("вход", w.Code)
	}
	c := panelCookie(t, w, "session")
	if c.MaxAge != 12*3600 {
		t.Fatal("начальный срок cookie", c.MaxAge)
	}
	return c
}

func TestPanelSessionLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, password := openTestPanel(t)
		start := now()
		active := panelLogin(t, n, password)
		idle := panelLogin(t, n, password)
		key := sessionKey(active.Value)
		time.Sleep(59 * time.Second)
		w := panelRequest(n, active, nil, "")
		if len(w.Result().Cookies()) != 0 || n.web.sessions[key].Until != start+12*3600 {
			t.Fatal("продление раньше минуты")
		}

		time.Sleep(time.Second)
		form := url.Values{"op": {"classes"}, "csrf": {panelCSRF(t, w)}}
		w = panelRequest(n, active, form, "")
		if w.Code != 303 || panelCookie(t, w, "session").MaxAge != 12*3600 || n.web.sessions[key].Until != now()+12*3600 {
			t.Fatal("POST не продлил сеанс", w.Code)
		}
		n = reopenPanel(t, n)
		if n.web.sessions[key].Until != now()+12*3600 || len(panelRequest(n, active, nil, "").Result().Cookies()) != 0 {
			t.Fatal("при перезапуске потеряны сроки продления")
		}

		time.Sleep(12*time.Hour - time.Minute)
		if !strings.Contains(panelRequest(n, idle, nil, "").Body.String(), "Вход администратора") {
			t.Fatal("сеанс действует после 12 часов простоя")
		}
		// Вкладки одновременно обращаются к продлённому сеансу.
		responses := make(chan *httptest.ResponseRecorder, 4)
		for range cap(responses) {
			go func() { responses <- panelRequest(n, active, nil, "") }()
		}
		renewed := 0
		for range cap(responses) {
			w = <-responses
			if !strings.Contains(w.Body.String(), "Выйти") {
				t.Fatal("продление не сохранило активный сеанс")
			}
			renewed += len(w.Result().Cookies())
		}
		if renewed != 1 {
			t.Fatal("число одновременных продлений", renewed)
		}

		end := start + 7*24*3600
		for now()+11*3600 < end {
			time.Sleep(11 * time.Hour)
			w = panelRequest(n, active, nil, "")
			c := panelCookie(t, w, "session")
			want := min(now()+12*3600, end)
			if c.Value != active.Value || int64(c.MaxAge) != want-now() || n.web.sessions[key].Until != want {
				t.Fatal("скользящий срок", now()-start, c.MaxAge)
			}
		}
		time.Sleep(time.Duration(end-now()-1) * time.Second)
		w = panelRequest(n, active, nil, "")
		if !strings.Contains(w.Body.String(), "Выйти") || len(w.Result().Cookies()) != 0 {
			t.Fatal("последняя секунда сеанса")
		}
		time.Sleep(time.Second)
		if !strings.Contains(panelRequest(n, active, nil, "").Body.String(), "Вход администратора") {
			t.Fatal("сеанс пережил семь дней")
		}
	})
}

func TestPanelSessionLimit(t *testing.T) {
	n, _ := openTestPanel(t)
	var key string
	for range 128 {
		key = sessionKey(secret())
		n.web.sessions[key] = session{CSRF: secret(), Until: now() + 3600, Absolute: now() + 86400}
	}
	w := httptest.NewRecorder()
	if n.web.startSession(w) || w.Code != 429 || len(w.Result().Cookies()) != 0 {
		t.Fatal("выдан лишний сеанс")
	}
	n.web.sessions[key] = session{CSRF: secret(), Until: now(), Absolute: now() + 86400}
	if !n.web.startSession(httptest.NewRecorder()) {
		t.Fatal("не освободилось место истёкшего сеанса")
	}
	n = reopenPanel(t, n)
	if _, ok := n.web.sessions[key]; ok || len(n.web.sessions) != 128 {
		t.Fatal("список сеансов после перезапуска", len(n.web.sessions))
	}
}

func reopenPanel(t *testing.T, n *Node) *Node {
	t.Helper()
	next, err := Open(n.cfg, "", "")
	if err != nil {
		t.Fatal(err)
	}
	return next
}

func TestPanelSessionRestart(t *testing.T) {
	n, password := openTestPanel(t)
	first := panelLogin(t, n, password)
	csrf := panelCSRF(t, panelRequest(n, first, nil, ""))
	path := n.path("sessions.json")
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("права на файл сеансов", err)
	}
	raw, err := os.ReadFile(path)
	hash := sha256.Sum256([]byte(first.Value))
	var saved map[string]map[string]any
	if err != nil || bytes.Contains(raw, []byte(first.Value)) || json.Unmarshal(raw, &saved) != nil || len(saved) != 1 {
		t.Fatal("формат файла сеансов", err)
	}
	entry := saved[hex.EncodeToString(hash[:])]
	if len(entry) != 3 || entry["CSRF"] != csrf || entry["Until"] == nil || entry["Absolute"] == nil {
		t.Fatal("сохранённые поля сеанса")
	}

	second := panelLogin(t, n, password)
	n = reopenPanel(t, n)
	if panelCSRF(t, panelRequest(n, first, nil, "")) != csrf {
		t.Fatal("CSRF изменился при перезапуске")
	}
	logout := url.Values{"op": {"logout"}, "csrf": {csrf}}
	w := panelRequest(n, first, logout, "")
	if w.Code != 303 || panelCookie(t, w, "session").MaxAge >= 0 {
		t.Fatal("выход", w.Code)
	}
	n = reopenPanel(t, n)
	if !strings.Contains(panelRequest(n, first, nil, "").Body.String(), "Вход администратора") {
		t.Fatal("завершённый сеанс восстановился")
	}
	third := panelLogin(t, n, password)
	change := url.Values{"op": {"password"}, "csrf": {panelCSRF(t, panelRequest(n, second, nil, ""))},
		"password": {password}, "new": {"новый пароль администратора"}}
	w = panelRequest(n, second, change, "")
	if w.Code != 303 || panelCookie(t, w, "session").MaxAge >= 0 {
		t.Fatal("смена пароля в другом сеансе", w.Code)
	}
	for _, current := range []*Node{n, reopenPanel(t, n)} {
		for _, c := range []*http.Cookie{second, third} {
			if !strings.Contains(panelRequest(current, c, nil, "").Body.String(), "Вход администратора") {
				t.Fatal("старый сеанс действует после смены пароля")
			}
		}
	}
}

func TestPanelStalePage(t *testing.T) {
	n, password := openTestPanel(t)
	invalid := &http.Cookie{Name: "__Host-login", Value: strings.Repeat("!", 43)}
	w := panelRequest(n, invalid, nil, "")
	login := panelCookie(t, w, "login")
	if !validSecret(login.Value) || login.Value != panelCSRF(t, w) {
		t.Fatal("повреждённая cookie входа")
	}
	auth := panelLogin(t, n, password)
	for _, test := range []struct {
		c         *http.Cookie
		op, title string
	}{
		{login, "login", "Вход администратора"},
		{auth, "logout", "Выйти"},
	} {
		csrf := panelCSRF(t, panelRequest(n, test.c, nil, ""))
		for _, origin := range []string{"", "https://other.invalid"} {
			form := url.Values{"op": {test.op}, "csrf": {csrf}, "password": {password}}
			if origin == "" {
				form.Set("csrf", "устарел")
			}
			w := panelRequest(n, test.c, form, origin)
			body := w.Body.String()
			if w.Code != 403 || !strings.Contains(body, test.title) || !strings.Contains(body, "Страница устарела — обновите её и повторите") || panelCSRF(t, w) != csrf {
				t.Fatal("страница при ошибке CSRF или Origin", test.op, origin, w.Code)
			}
		}
	}
	w = panelRequest(n, nil, url.Values{"op": {"login"}}, "")
	if w.Code != 403 || panelCookie(t, w, "login").Value != panelCSRF(t, w) {
		t.Fatal("нет новой формы после истечения cookie")
	}
}
