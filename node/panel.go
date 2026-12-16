package node

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	_ "embed"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/skip2/go-qrcode"
	"github.com/splify2/xsteer/internal/qos"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/service"
	flags "github.com/splify2/xsteer/third_party/twemoji-flags"
	"github.com/splify2/xsteer/xlink"
)

//go:embed panel.html
var html string

type panel struct {
	n           *Node
	auth        sync.RWMutex // Смена пароля не должна вклиниться между проверкой пароля и выдачей сеанса.
	mu          sync.Mutex
	sessions    map[string]session
	counts      map[string]int
	minute, otp int64
	slots       chan struct{}
}

func newPanel(n *Node) *panel {
	p := &panel{n: n, sessions: map[string]session{}, slots: make(chan struct{}, 2)}
	p.loadSessions()
	return p
}
func secret() string { v := random(); return base64.RawURLEncoding.EncodeToString(v[:]) }
func validSecret(s string) bool {
	if len(s) != base64.RawURLEncoding.EncodedLen(32) {
		return false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == 32
}
func (p *panel) limit(key string, max int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if minute := now() / 60; minute != p.minute {
		p.counts = map[string]int{}
		p.minute = minute
	}
	if len(p.counts) >= 4096 {
		return false
	}
	p.counts[key]++
	return p.counts[key] <= max
}
func (p *panel) totp(code string) bool { return p.checkTOTP(code, now()/30) }
func (p *panel) checkTOTP(code string, step int64) bool {
	if p.n.cfg.TOTP == "" {
		return true
	}
	key, e := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(strings.ToUpper(p.n.cfg.TOTP), "="))
	if e != nil || len(key) < 16 {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for t := step - 1; t <= step+1; t++ {
		h := hmac.New(sha1.New, key)
		h.Write(be.AppendUint64(nil, uint64(t)))
		b := h.Sum(nil)
		value := (be.Uint32(b[b[19]&15:]) & 0x7fffffff) % 1000000
		if t > p.otp && hmac.Equal([]byte(fmt.Sprintf("%06d", value)), []byte(code)) {
			p.otp = t
			return true
		}
	}
	return false
}
func (p *panel) login(r *http.Request) bool {
	p.n.mu.Lock()
	hash, salt := p.n.data.Password, p.n.data.Salt
	p.n.mu.Unlock()
	v := passwordHash(r.PostFormValue("password"), salt)
	return subtle.ConstantTimeCompare(v[:], hash[:]) == 1 && p.totp(r.PostFormValue("otp"))
}
func cookie(w http.ResponseWriter, key, v string, age int) {
	http.SetCookie(w, &http.Cookie{Name: "__Host-" + key, Value: v, Secure: true, Path: "/", SameSite: http.SameSiteStrictMode, HttpOnly: true, MaxAge: age})
}
func value(r *http.Request, name string) string {
	c, e := r.Cookie("__Host-" + name)
	if e != nil {
		return ""
	}
	return c.Value
}
func (p *panel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	src, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !p.limit(src, 120) {
		w.WriteHeader(429)
		return
	}
	if r.Method == "POST" && (r.URL.Path == "/v2/bootstrap" || r.URL.Path == "/v2/join") {
		if r.Header.Get("Content-Type") != "application/octet-stream" || !p.limit("b"+src, 24) {
			w.WriteHeader(403)
			return
		}
		b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
		if e != nil || len(b) < 33 {
			w.WriteHeader(400)
			return
		}
		out, e := p.n.bootstrapRequest(r.URL.Path == "/v2/join", b, src)
		if e != nil {
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(out)
		return
	}
	if r.URL.Path != "/" || r.Method != "POST" && r.Method != "GET" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	sid := value(r, "session")
	s, logged := p.lookupSession(sid)
	csrf := s.CSRF
	if !logged {
		csrf = value(r, "login")
		if !validSecret(csrf) {
			csrf = secret()
			cookie(w, "login", csrf, 600)
		}
	}
	if r.Method == "GET" {
		if logged {
			p.renewSession(w, sid, s)
		}
		p.render(w, logged, csrf, "", "", r.URL.Query())
		return
	}
	stale := func() {
		w.WriteHeader(http.StatusForbidden)
		p.render(w, logged, csrf, "Страница устарела — обновите её и повторите", "", nil)
	}
	if origin := r.Header.Get("Origin"); origin != "" && origin != "https://"+r.Host {
		stale()
		return
	}
	upload := strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data")
	if upload && logged {
		r.Body = http.MaxBytesReader(w, r.Body, 64<<20)
		if r.ParseMultipartForm(1<<20) != nil {
			w.WriteHeader(400)
			return
		}
		defer r.MultipartForm.RemoveAll()
	} else {
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		if r.ParseForm() != nil {
			w.WriteHeader(400)
			return
		}
	}
	if !hmac.Equal([]byte(csrf), []byte(r.PostForm.Get("csrf"))) {
		stale()
		return
	}
	op := r.PostForm.Get("op")
	if !logged {
		if op != "login" || !p.limit("l"+src, 6) {
			w.WriteHeader(429)
			return
		}
		select {
		case p.slots <- struct{}{}:
			defer func() { <-p.slots }()
		default:
			w.WriteHeader(429)
			return
		}
		p.auth.RLock()
		defer p.auth.RUnlock()
		ok := p.login(r)
		action := "Вход"
		if !ok {
			action = "Отказ во входе"
		}
		p.n.change("администратор", action, src, func(*Network) error { return nil })
		if !ok {
			w.WriteHeader(403)
			p.render(w, false, csrf, "Вход отклонён", "", nil)
			return
		}
		if !p.startSession(w) {
			return
		}
		cookie(w, "login", "", -1)
	} else if op == "password" {
		if !p.limit("l"+src, 6) || !p.changePassword(r, src) {
			w.WriteHeader(403)
			p.render(w, true, csrf, "Не удалось сменить пароль. Проверьте текущий пароль и повторите.", "", nil)
			return
		}
		cookie(w, "session", "", -1)
	} else if op == "logout" {
		if err := p.endSession(sid); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			p.render(w, true, csrf, "Не удалось завершить сеанс. Повторите выход.", "", nil)
			return
		}
		cookie(w, "session", "", -1)
	} else {
		p.renewSession(w, sid, s)
		link, e := p.action(op, src, r)
		if e != nil {
			w.WriteHeader(400)
			msg := "Операция отклонена. Проверьте права, параметры и доступность корня."
			var ue userError
			if errors.As(e, &ue) {
				msg = string(ue)
			}
			p.render(w, true, csrf, msg, "", nil)
			return
		}
		if link != "" {
			p.render(w, true, csrf, "Сохраните ссылку сейчас. Повторный показ невозможен.", link, nil)
			return
		}
	}
	target := "/"
	switch op {
	case "directory", "details", "transfer", "promote":
		target += "#nodes"
	case "sni", "primary", "classes":
		target += "#settings"
	case "publish", "update", "replicate", "remove":
		target += "#down"
	case "rotate", "rotate-root", "main":
		target += "#expert"
	case "revoke", "ban", "egress", "approve":
		target += "#devices"
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}
func number(s string) int { n, _ := strconv.Atoi(s); return n }
func (p *panel) action(op, src string, r *http.Request) (string, error) {
	n := p.n
	f := r.PostForm.Get
	key := f("id")
	if op == "promote" && f("confirm") == "yes" {
		return "", n.promote(key, src)
	}
	if op == "sni" || op == "primary" {
		return "", n.change("администратор", "Обновление SNI", src, func(s *Network) error {
			if op == "primary" {
				next := slices.Clone(s.SNI)
				i := slices.Index(next, f("primary"))
				if i < 0 {
					return userError("Такого имени уже нет. Обновите страницу")
				}
				copy(next[1:], next[:i])
				next[0] = f("primary")
				return n.refreshTLS(s, next)
			}
			names, err := parseNames(f("names"))
			if err != nil {
				return err
			}
			days := 7
			if f("grace") != "" {
				days = number(f("grace"))
			}
			if days < 1 || days > 365 {
				return userError("Задайте переходный период от 1 до 365 дней")
			}
			if err = s.retire(names, days); err != nil {
				return err
			}
			return n.refreshTLS(s, names)
		})
	}
	if op == "details" {
		return "", n.change("администратор", "Название и страна сервера", src, func(s *Network) error {
			return n.updateDetails(s, details{key, f("display_name"), f("country")})
		})
	}
	if op == "issue" {
		var rights uint16
		for _, v := range r.PostForm["rights"] {
			rights |= uint16(number(v))
		}
		days := number(f("days"))
		if days < 1 || days > 365 {
			return "", denied
		}
		select {
		case p.slots <- struct{}{}:
			defer func() { <-p.slots }()
		default:
			return "", denied
		}
		return n.issue(Grant{DisplayName: f("display_name"), Country: f("country"), Full: f("full") == "yes", Exit: f("exit"), SNI: f("sni"), NodeName: f("node_label"), Label: f("label"), Role: f("role"), Until: now() + int64(days*86400), Limit: number(f("limit")), Rights: rights, Nodes: r.PostForm["nodes"]}, f("pin"), src)
	}
	if op == "classes" {
		var rules []qos.Rule
		for _, line := range strings.Fields(f("rules")) {
			r, ok := qos.ParseRule(line)
			if !ok {
				return "", userError("Проверьте правило «" + line + "». Укажите протокол, порт и класс через /, например udp/27015/xlossless")
			}
			if len(rules) >= 64 {
				return "", userError("Можно задать до 64 правил. Удалите лишние строки")
			}
			rules = append(rules, r)
		}
		return "", n.change("администратор", "Классы xtun", src, func(s *Network) error { s.Traffic = rules; return nil })
	}
	if op == "replicate" {
		if err := n.replicate(key, f("node"), src); err != nil {
			return "", userError("Не удалось скопировать файл. Проверьте связь со вторым сервером и ключ проверки обновлений на нём")
		}
		return "", nil
	}
	actions := map[string]string{"update": "Публикация обновления", "rotate-root": "Смена корня", "directory": "Изменение каталога", "egress": "Изменение выхода", "revoke": "Отзыв токена", "ban": "Отзыв устройства", "approve": "Одобрение заявки", "transfer": "Передача управления", "rotate": "Ротация издателя", "main": "Назначение главной ноды", "publish": "Публикация xdown", "remove": "Удаление публикации"}
	if actions[op] == "" || len(key) > 64 || strings.Trim(key, "0123456789abcdef") != "" {
		return "", denied
	}
	return "", n.change("администратор", actions[op]+" · "+key, src, func(s *Network) error {
		switch op {
		case "directory":
			m := s.member(key)
			port, e := strconv.ParseUint(f("port"), 10, 16)
			limit, err := strconv.ParseUint(f("link"), 10, 32)
			if m == nil {
				return userError("Сервер уже удалён из сети. Обновите страницу")
			}
			if e != nil || port == 0 {
				return userError("Укажите внешний порт от 1 до 65535")
			}
			if err != nil {
				return userError("Введите скорость целым числом в кбит/с. Для автоматического замера укажите 0")
			}
			m.Port, m.Override, m.Disabled = uint16(port), uint32(limit), f("disabled") == "yes"
			if !slices.ContainsFunc(s.Members, func(v Member) bool { return !v.Disabled }) {
				return userError("Оставьте в каталоге хотя бы один сервер, чтобы устройства могли подключаться")
			}
			if err := n.publishDirectory(s); err != nil {
				return userError("Не удалось подписать каталог. Проверьте связь с главным сервером и доступ к корневому ключу")
			}
			return nil
		case "egress":
			i, ok := s.index.devices[key]
			limit, err := strconv.ParseUint(f("kbps"), 10, 32)
			if !ok || err != nil || limit > 10000000 || len(s.Devices[i].Chain) == 0 {
				return denied
			}
			s.Devices[i].Egress = f("allow") == "yes"
			s.Devices[i].Kbps = int(limit)
			return nil
		case "revoke":
			if t := s.token(key); t != nil {
				t.Revoked = true
				return nil
			}
		case "approve", "ban":
			if i, ok := s.index.devices[key]; ok {
				if op == "approve" {
					return n.approve(s, &s.Devices[i])
				}
				s.Devices[i].Revoked = true
				return nil
			}
		case "main":
			if f("confirm") != "yes" || key != n.id {
				return denied
			}
			if _, e := n.root(); e != nil {
				return e
			}
			s.Main = n.id
			return n.refreshTLS(s, s.SNI)
		case "rotate-root":
			if f("confirm") != "yes" || key != n.id {
				return denied
			}
			if s.cross() != nil {
				return userError("Ещё идёт переход на новый корневой ключ. Дождитесь окончания семи дней")
			}
			if err := n.rotateRoot(s); err != nil {
				return userError("Не удалось сменить корневой ключ. Проверьте доступность главного сервера, ключа и сроки сертификатов")
			}
			return nil
		case "rotate":
			if f("confirm") != "yes" {
				return denied
			}
			return n.rotate(s)
		case "transfer":
			if f("confirm") != "yes" || s.member(key) == nil || key == n.id || now()-n.stats[key].Seen > 12 {
				return denied
			}
			s.Manager = key
			return nil
		case "remove":
			if len(key) == 64 {
				if e := os.Remove(n.path("objects/" + key + ".pub")); e != nil {
					return e
				}
				_ = os.Remove(n.path("objects/" + key + ".xdm"))
				return nil
			}
		case "publish", "update":
			file, _, e := r.FormFile("object")
			if e != nil {
				return e
			}
			defer file.Close()
			tmp, e := os.CreateTemp(n.cfg.Dir, ".upload-")
			if e != nil {
				return e
			}
			defer os.Remove(tmp.Name())
			_, e = io.Copy(tmp, file)
			if err := tmp.Close(); err != nil {
				return err
			}
			if e != nil {
				return e
			}
			if op == "update" {
				if n.cfg.UpdateKey == "" {
					return userError("На сервере не задан открытый ключ издателя. Добавьте XNODE_UPDATE_KEY в настройки сервера")
				}
				mf, _, e := r.FormFile("manifest")
				if e != nil {
					return userError("Выберите подписанный файл с описанием обновления")
				}
				defer mf.Close()
				raw, e := io.ReadAll(io.LimitReader(mf, 8169))
				if e != nil {
					return e
				}
				e = service.PublishUpdate(n.path("objects"), tmp.Name(), raw, n.cfg.UpdateKey)
				switch {
				case errors.Is(e, service.ErrVersion):
					return userError("На сервере уже есть такая версия с другим файлом или более новая версия")
				case errors.Is(e, service.ErrDigest):
					return userError("Файл не совпадает с подписанным описанием. Проверьте, что выбрали одну и ту же сборку")
				case e != nil:
					return userError("Не удалось опубликовать обновление. Проверьте подпись, открытый ключ издателя и файлы сборки")
				}
				return nil
			}
			_, e = service.Publish(n.path("objects"), tmp.Name())
			return e
		}
		return denied
	})
}

type pager struct {
	Page, Prev, Next, Count int
	Key                     string
}

func window(q url.Values, key string, count int) (pager, int, int) {
	const size = 50
	last := max(1, (count+size-1)/size)
	current := min(last, max(1, number(q.Get(key))))
	start := (current - 1) * size
	return pager{current, max(1, current-1), min(last, current+1), count, key}, start, min(count, start+size)
}

type view struct {
	Paths               map[string]devicePath
	Edit                string
	Pending             int
	InitialIP           string
	ForwardBlocked      bool
	Egress              string
	Usage               map[string]usage
	TPage, DPage, APage pager
	TokenRows           []Token
	DeviceRows          []Device
	Events              []Event
	ControllerName      string
	Network
	CSRF, Message, Link, ID, TLS, Controller string
	QR                                       template.URL
	Logged, Active, Offline, OTP, HasRoot    bool
	Stats                                    map[string]Metrics
	Objects                                  []string
}

var flagCSS = template.CSS(`@font-face{font-family:TwemojiFlags;src:url(data:font/woff2;base64,` + base64.StdEncoding.EncodeToString(flags.WOFF2) + `) format("woff2");unicode-range:U+1F1E6-1F1FF}`)

func (m Member) Title() string {
	title := m.DisplayName
	if title == "" {
		title = m.Name
	}
	if flag := xlink.Flag(m.Country); flag != "" {
		return flag + " " + title
	}
	return title
}

var page = template.Must(template.New("panel").Funcs(template.FuncMap{
	"fontCSS":   func() template.CSS { return flagCSS },
	"flag":      xlink.Flag,
	"countries": func() any { return xlink.Countries },
	"role": func(role string) string {
		return map[string]string{"device": "Устройство", "config": "Гость", "request": "С одобрением", "join": "Новая нода", "admin": "Администратор XSC2"}[role]
	},
	"rights": func(rights uint16) string {
		var names []string
		for bit, name := range []string{"xtun", "xlink", "xdown", "xdns", "xlossless"} {
			if rights&(1<<bit) != 0 {
				names = append(names, name)
			}
		}
		return strings.Join(names, ", ")
	},
	"when": func(t int64) string { return time.UnixMilli(t).UTC().Format("02.01.2006 15:04:05") },
	"slow": func(k uint32) string {
		switch k {
		case 1:
			return "Ограничение скорости"
		case 2:
			return "Перегрузка пути"
		case 3:
			return "Предел конечной точки"
		default:
			return "Нет оценки"
		}
	},
	"expires":  func(b []byte) int64 { return int64(be.Uint64(b[12:])) },
	"expired":  func(until int64) bool { return until <= now() },
	"rootDate": func(t uint64) string { return time.Unix(int64(t), 0).UTC().Format("02.01.2006 15:04") },
	"date":     func(t int64) string { return time.Unix(t, 0).UTC().Format("02.01.2006 15:04") },
	"online":   func(t int64) bool { return now()-t < 12 },
	"hex":      func(k Key) string { return hex.EncodeToString(k[:]) },
	"size": func(b uint64) string {
		const unit = 1024
		if b < unit {
			return strconv.FormatUint(b, 10) + " Б"
		}
		f, i := float64(b), 0
		for f >= unit && i < 4 {
			f /= unit
			i++
		}
		return strconv.FormatFloat(f, 'f', 1, 64) + " " + []string{"Б", "КБ", "МБ", "ГБ", "ТБ"}[i]
	},
	"expiry": func(b []byte) int64 {
		chain, err := provider.ParseChain(b)
		if err != nil || len(chain) == 0 {
			return 0
		}
		return int64(chain[len(chain)-1].End)
	},
}).Parse(html))

func (p *panel) render(w http.ResponseWriter, logged bool, csrf, msg, link string, q url.Values) {
	n := p.n
	v := view{Logged: logged, CSRF: csrf, Message: msg, Link: link, OTP: n.cfg.TOTP != ""}
	if logged {
		n.mu.Lock()
		v.Network = n.data.Network
		v.ID = n.id
		v.Edit = q.Get("edit")
		v.Pending = n.pending(&v.Network)
		v.InitialIP = v.member(v.Main).Address.Addr().String()
		v.Active = v.Manager == n.id
		v.Offline = !v.Active && time.Since(n.lastSync) > time.Minute
		v.Controller = v.member(v.Manager).Panel.String()
		v.ControllerName = v.member(v.Manager).Title()
		v.Stats = map[string]Metrics{}
		for k, m := range n.stats {
			v.Stats[k] = m.fresh(now())
		}
		local := v.Stats[n.id]
		local.Seen = now()
		v.Stats[n.id] = local
		_, err := n.root()
		v.HasRoot = err == nil
		n.mu.Unlock()
		v.TLS = n.tls.describe()
		if pin := n.tls.pin(); pin != (Key{}) {
			v.TLS += fmt.Sprintf(" · SHA-256 %x", pin[:])
		}
		var first, last int
		v.TPage, first, last = window(q, "tokens", len(v.Tokens))
		v.TokenRows = slices.Clone(v.Tokens[len(v.Tokens)-last : len(v.Tokens)-first])
		slices.Reverse(v.TokenRows)
		v.DPage, first, last = window(q, "devices", len(v.Devices))
		v.DeviceRows = v.Devices[first:last]
		v.Egress = n.cfg.Egress
		v.ForwardBlocked = v.Egress == "nat" && forwardingBlocked(v.Pool)
		v.Usage = map[string]usage{}
		v.Paths = map[string]devicePath{}
		n.mu.Lock()
		for _, d := range v.DeviceRows {
			if p := n.paths[d.ID]; p != nil {
				v.Paths[d.ID] = p.display(now())
			}
			u := n.traffic[d.ID]
			if now()-u.measured > 60 {
				u.Delivery = xlink.Delivery{}
			}
			v.Usage[d.ID] = u
		}
		n.mu.Unlock()
		v.APage, first, last = window(q, "audit", len(v.Audit))
		for i := first; i < last; i++ {
			v.Events = append(v.Events, v.Audit[(v.Cursor+len(v.Audit)-1-i)%len(v.Audit)])
		}
		entries, _ := os.ReadDir(n.path("objects"))
		for _, f := range entries {
			if strings.HasSuffix(f.Name(), ".pub") {
				v.Objects = append(v.Objects, strings.TrimSuffix(f.Name(), ".pub"))
			}
		}
		if link != "" {
			// Целые шесть пикселей на модуль сохраняют сетку для чтения PNG в приложении.
			b, _ := qrcode.Encode(link, qrcode.Medium, -6)
			v.QR = template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(b))
		}
	}
	if e := page.Execute(w, v); e != nil {
		return
	}
}
func (v view) NodeName(k string) string {
	if m := v.member(k); m != nil {
		return m.Title()
	}
	return k
}
func (v view) Source(e Event) string { return v.source(e) }
func (v view) Blocked(d Device) bool {
	t := v.token(d.Token)
	return d.Revoked || t == nil || t.Revoked || t.Until <= now()
}
func (v view) Label(tok string) string {
	if t := v.token(tok); t != nil {
		return t.Label
	}
	return ""
}

// У каждой панели отдельный пароль. При смене завершаются все её сеансы.
func (p *panel) changePassword(r *http.Request, src string) bool {
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		return false
	}
	p.auth.Lock()
	defer p.auth.Unlock()
	password := r.PostForm.Get("new")
	if len([]rune(password)) < 14 || !p.login(r) {
		return false
	}
	n := p.n
	salt := random()
	hash := passwordHash(password, salt)
	n.mu.Lock()
	defer n.mu.Unlock()
	old := n.data
	n.data.Password, n.data.Salt = hash, salt
	s := n.data.Network
	if s.Manager == n.id {
		if n.archive(s) != nil {
			n.data = old
			return false
		}
		s.Audit = slices.Clone(s.Audit)
		s.record("администратор", "Смена пароля", src)
		s.Revision++
	}
	// После записи нового пароля старые сеансы уже не должны восстановиться
	// даже при остановке процесса между двумя атомарными записями.
	p.mu.Lock()
	err := p.storeSessions(map[string]session{})
	p.mu.Unlock()
	if err != nil || n.save(s) != nil {
		n.data = old
		return false
	}
	return true
}

func (v view) Address(d Device) string { return v.prefix(d.Slot) }
