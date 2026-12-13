package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/internal/desktop"
	"github.com/splify2/xsteer/invite"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
)

func TestBridgeActions(t *testing.T) {
	for _, name := range []string{"connect", "addApp", "checkUpdate", "install", "copyLog", "newProfile", "openQR", "dismiss"} {
		if got, err := parseAction(`{"action":"` + name + `"}`); err != nil || got != (action{Name: name}) {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
	for raw, want := range map[string]action{
		`{"action":"server","id":"aa.test.xst"}`:                     {Name: "server", ID: "aa.test.xst"},
		`{"action":"mode","mode":"only"}`:                            {Name: "mode", Mode: "only"},
		`{"action":"mode","mode":"except"}`:                          {Name: "mode", Mode: "except"},
		`{"action":"mode","mode":"all"}`:                             {Name: "mode", Mode: "all"},
		`{"path":"C:\\Apps\\Браузер.exe","on":false,"action":"app"}`: {Name: "app", Path: `C:\Apps\Браузер.exe`},
		`{"action":"download","src":" https://example.test/a "}`:     {Name: "download", Src: "https://example.test/a"},
		`{"action":"opt","key":"kill","value":true}`:                 {Name: "opt", Key: "kill", On: true},
		`{"action":"opt","key":"v6","value":false}`:                  {Name: "opt", Key: "v6"},
		`{"action":"opt","key":"autostart","value":true}`:            {Name: "opt", Key: "autostart", On: true},
		`{"action":"opt","key":"rate","value":"300"}`:                {Name: "opt", Key: "rate", Value: "300"},
		`{"action":"opt","key":"transport","value":"quic"}`:          {Name: "opt", Key: "transport", Value: "quic"},
		`{"action":"join","link":" xs2://2/test ","pin":"0012"}`:     {Name: "join", Link: "xs2://2/test", PIN: "0012"},
	} {
		if got, err := parseAction(raw); err != nil || got != want {
			t.Errorf("%s: %v, %v", raw, got, err)
		}
	}
	for _, raw := range []string{
		`null`, `{}`, `[]`, `{"action":"start"}`, `{"action":"connect"}{}`,
		`{"action":"server","id":"auto","id":"bb"}`, `{"action":"connect","id":true}`,
		`{"action":"server","id":"a\u0000b"}`, `{"action":"mode","mode":"off"}`,
		`{"action":"app","path":"app.exe"}`, `{"action":"app","path":"a.txt","on":true}`,
		`{"action":"opt","key":"kill","value":"false"}`, `{"action":"opt","key":"transport","value":[]}`,
		`{"action":"opt","key":"rate","value":50}`, `{"action":"join","link":"abc","pin":null}`,
		`{"action":"download","src":" "}`, strings.Repeat("x", invite.MaxLength+8193),
	} {
		if _, err := parseAction(raw); !errors.Is(err, errAction) {
			t.Errorf("принято неверное сообщение %.100s", raw)
		}
	}
}

func TestBridgeResources(t *testing.T) {
	for name, mime := range map[string]string{
		"index.html": "text/html", "steerui.css": "text/css", "xsteer.css": "text/css", "tokens/fonts.css": "text/css",
		"app.js": "text/javascript", "bridge.js": "text/javascript", "logo.png": "image/png",
		"assets/fonts/onest-cyrillic.woff2": "font/woff2", "fonts/TwemojiCountryFlags.woff2": "font/woff2",
	} {
		b, m := resource(origin + name)
		if len(b) == 0 || !strings.HasPrefix(m, mime) || name == "index.html" && !bytes.Contains(b, []byte("default-src 'none'")) {
			t.Errorf("ресурс %s (%s)", name, m)
		}
	}
	for _, uri := range []string{"file:///index.html", "https://example.test/index.html", origin + "../index.html", origin + "index.html?demo=on", origin + "app.go"} {
		if b, _ := resource(uri); b != nil {
			t.Errorf("лишний ресурс %q", uri)
		}
	}
}

func TestBridgeOutbox(t *testing.T) {
	now := time.Now()
	var sent []string
	send := func(raw string) error {
		var s uiState
		if err := json.Unmarshal([]byte(raw), &s); err != nil {
			return err
		}
		sent = append(sent, s.Conn)
		return nil
	}
	var b outbox
	for _, step := range []struct {
		ms   int
		conn string
	}{
		{0, "off"}, {10, "wait"}, {249, "off"}, {250, "on"}, {500, "on"}, {501, "wait"}, {750, "on"}, {751, "off"},
	} {
		b.dirty = true
		if err := b.flush(now.Add(time.Duration(step.ms)*time.Millisecond), uiState{Conn: step.conn}, send); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Join(sent, ",") != "off,on,wait,off" || b.dirty {
		t.Fatal(sent)
	}
}

// Профиль с настоящей подписью XSN5 и временным ключом. Внешних
// подключений нет, адреса принадлежат сети для документации.
func sampleProfile(t *testing.T) desktop.Profile {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	until := now.AddDate(1, 0, 0)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now, NotAfter: until, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, root, root, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	d := xlink.Directory{Serial: 5, Start: uint64(now.Unix()) - 60, End: uint64(until.Unix()), Main: [32]byte{1},
		CAHash: sha256.Sum256(der), SNI: []string{"edge.example.test"}, Pool: netip.MustParsePrefix("10.77.0.0/16")}
	for i, row := range []struct {
		name, city, country string
		rtt                 uint32
	}{
		{"aa.test.xst", "Хельсинки", "FI", 38000}, {"ab.test.xst", "Франкфурт", "DE", 47000},
		{"ac.test.xst", "Амстердам", "NL", 52000}, {"ad.test.xst", "Франкфурт 2", "DE", 164000},
	} {
		d.Nodes = append(d.Nodes, xlink.Node{Key: [32]byte{byte(i + 1)}, Addr: netip.MustParseAddrPort(fmt.Sprintf("192.0.2.%d:443", i+1)), Modes: 3, Name: row.name, DisplayName: row.city, Country: row.country, RTT: row.rtt})
	}
	raw, err := d.Sign(key)
	if err != nil {
		t.Fatal(err)
	}
	sec := &conf.Secrets{HasPriv: true}
	rand.Read(sec.Priv[:])
	defer sec.Wipe()
	chain, err := (provider.Cert{Role: provider.Device, Rights: provider.Tun | provider.DNS, Start: d.Start, End: d.End, Key: desktop.Public(sec)}).Sign(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &conf.Conf{Provider: true, Trust: provider.Trust{Root: [32]byte(pub), Chain: chain}, SignedNodes: raw,
		SNI: d.SNI[0], TLSName: d.SNI[0], TLSCA: der, Addr: 0x0a4d0007, AddrPlen: 24, Transport: "auto",
		Peers: []conf.Peer{{Name: d.Nodes[0].Name, Pub: d.Main, Allowed: []conf.Allowed{{Plen: 0}}}}}
	data, err := conf.Render(cfg, sec)
	if err != nil {
		t.Fatal(err)
	}
	p, err := desktop.Import(t.Context(), data, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Name = "Дом"
	return p
}

type testWindow struct {
	platform
	work chan func()
}

func (w testWindow) scan()                                     {}
func (w testWindow) file(string, string, bool) (string, error) { return sampleApp, nil }
func (w testWindow) confirm(string) bool                       { return true }
func (w testWindow) login(bool) error                          { return nil }

const sampleApp = `C:\Program Files\xsteer\xsteer.exe`

func (w testWindow) post(f func()) { w.work <- f }
func (w testWindow) next(t *testing.T) {
	t.Helper()
	select {
	case f := <-w.work:
		f()
	case <-time.After(5 * time.Second):
		t.Fatal("нет ответа от моста")
	}
}

// XSTEER_UI_STATES=1 go test -v -count=1 -run '^TestBridgeState$' ./cmd/xsteer-gui
// печатает сообщения для снимков страницы через тот же outbox, что у окна.
func TestBridgeState(t *testing.T) {
	w := testWindow{work: make(chan func(), 4)}
	c := desktop.NewController(func(ctx context.Context, _ desktop.Profile, _ *desktop.Controller) error {
		<-ctx.Done()
		return ctx.Err()
	})
	defer func() { <-c.Stop() }()
	a := app{ctx: t.Context(), platform: w, call: func(ctx context.Context, cmd desktop.Command) (desktop.Status, error) { return c.Handle(ctx, cmd), nil }}
	a.store = desktop.Store{Path: filepath.Join(t.TempDir(), "profiles"), Protect: func(b []byte) ([]byte, error) { return bytes.Clone(b), nil }}
	if err := a.init(); err != nil {
		t.Fatal(err)
	}
	var box outbox
	now := time.Now()
	emit := func(name string) uiState {
		t.Helper()
		now = now.Add(time.Second)
		if a.view.Profile != nil {
			a.view.Profile.Device = "Ноутбук"
		}
		box.dirty = true
		var raw string
		if err := box.flush(now, a.snapshot(), func(s string) error { raw = s; return nil }); err != nil {
			t.Fatal(err)
		}
		var state uiState
		if err := json.Unmarshal([]byte(raw), &state); err != nil {
			t.Fatal(name, err)
		}
		if state.Apps == nil || state.Servers == nil || state.Log == nil || state.Downloads == nil {
			t.Fatalf("%s: null вместо массива", name)
		}
		for _, key := range []string{"profile", "join", "conn", "server", "node", "relay", "reroute", "rtt", "rx", "tx", "servers", "error", "mode", "apps", "version", "update", "downloads", "opts", "log"} {
			if !strings.Contains(raw, `"`+key+`":`) {
				t.Errorf("нет поля %s", key)
			}
		}
		for _, secret := range []string{"PrivateKey", "Credentials", "xs2://", "test-pin", "XNodes64", "ProviderRoot"} {
			if strings.Contains(raw, secret) {
				t.Fatalf("%s: в JSON есть %s", name, secret)
			}
		}
		if os.Getenv("XSTEER_UI_STATES") == "1" {
			fmt.Printf("%s\t%s\n", name, raw)
		}
		return state
	}
	if s := emit("join"); s.Profile != nil || s.Join.PIN {
		t.Fatal("первый запуск")
	}
	link, err := invite.Seal(invite.Bootstrap, []byte("test"), "test-pin")
	if err != nil {
		t.Fatal(err)
	}
	a.handle(action{Name: "join", Link: link})
	if s := emit("pin"); !s.Join.PIN || s.Error != nil {
		t.Fatal("не запрошен PIN")
	}
	p := sampleProfile(t)
	a.view.Join.PIN = false
	if err := a.save(desktop.Vault{Profiles: []desktop.Profile{p}}); err != nil {
		t.Fatal(err)
	}
	if s := emit("off"); s.Conn != "off" || s.Server != "auto" || s.Mode != "all" || !s.Options.Kill || !s.Options.V6 || len(s.Servers) != 5 {
		t.Fatal("профиль")
	}
	a.handle(action{Name: "server", ID: "aa.test.xst"})
	a.handle(action{Name: "connect"})
	w.next(t)
	w.next(t)
	if s := emit("wait"); s.Conn != "wait" || s.Node == nil || *s.Node != "aa.test.xst" || !s.Locked {
		t.Fatal("запуск", a.problem)
	}
	c.Logf("Соединение установлено")
	st := c.Snapshot()
	if st.DisplayName != "Хельсинки" || st.Country != "FI" {
		t.Fatal("каталог XSN5")
	}
	// Только показатели живого соединения заданы примером.
	st.Connected = true
	st.Path.RTTUS = 38000
	a.applyStatus(st, nil, now)
	st.Received, st.Sent = 6075000, 400000
	a.applyStatus(st, nil, now.Add(time.Second))
	if s := emit("on"); s.Conn != "on" || s.RTT == nil || *s.RTT != 38 || s.RX == nil || *s.RX != 48.6e6 || s.TX == nil || *s.TX != 3.2e6 || len(s.Log) != 1 {
		t.Fatal("показатели соединения")
	}
	a.handle(action{Name: "server", ID: "auto"})
	if s := emit("locked"); s.Conn != "on" || s.Error == nil || !s.Error.Local || s.Server != "aa.test.xst" {
		t.Fatal("ошибка действия не должна менять соединение")
	}
	a.handle(action{Name: "dismiss"})
	st.Path.Relay = "192.0.2.2:443"
	st.Path.Reroute = xlink.Describe(xlink.Report{Action: 2, Transport: 2, Shelf: 4000, Result: 52000, Rate: 48600}, xlink.Capacity{})
	st.Received *= 2
	st.Sent *= 2
	a.applyStatus(st, nil, now.Add(time.Second))
	if s := emit("relay"); s.Relay == nil || *s.Relay != "ab.test.xst" || s.Reroute == "" || s.Servers[1].Name != "Франкфурт" || s.Servers[1].Country != "DE" {
		t.Fatal("входная нода")
	}
	a.handle(action{Name: "connect"})
	w.next(t)
	<-c.Stop()
	a.poll()
	w.next(t)
	a.handle(action{Name: "server", ID: "auto"})
	a.applyStatus(desktop.Status{}, errors.New("connection timeout"), now)
	if s := emit("error"); s.Conn != "off" || s.Error == nil || s.Error.Local || s.Error.More != "connection timeout" || s.RX != nil || s.Relay != nil {
		t.Fatal("ошибка после отключения")
	}
	a.handle(action{Name: "dismiss"})
	if a.snapshot().Error != nil {
		t.Fatal("уведомление не закрыто")
	}
	for _, ac := range []action{
		{Name: "opt", Key: "kill"}, {Name: "opt", Key: "v6"},
		{Name: "opt", Key: "rate", Value: "100"}, {Name: "opt", Key: "transport", Value: "tcp"},
		{Name: "opt", Key: "autostart", On: true},
	} {
		if err := a.act(ac); err != nil {
			t.Fatal(ac, err)
		}
	}
	if o := emit("settings").Options; o.Kill || o.V6 || o.Rate != "100" || o.Transport != "tcp" || !o.Autostart {
		t.Fatal(o)
	}

	// Профиль с уже сохранённым режимом загружается и на ARM64.
	p, _ = a.selected()
	p.Policy = desktop.Policy{Mode: "only", Kill: true}
	if err := a.replace(p); err != nil {
		t.Fatal(err)
	}
	icon, _ := resource(origin + "logo.png")
	a.running = map[string]program{
		strings.ToLower(sampleApp):        {Name: "xsteer", Path: sampleApp, Icon: "data:image/png;base64," + base64.StdEncoding.EncodeToString(icon)},
		`c:\windows\system32\svchost.exe`: {Name: "svchost", Path: `C:\Windows\System32\svchost.exe`, System: true},
		`c:\apps\browser.exe`:             {Name: "Browser", Path: `C:\Apps\Browser.exe`},
	}
	a.handle(action{Name: "addApp"})
	a.handle(action{Name: "app", Path: `C:\Apps\Browser.exe`, On: true})
	a.handle(action{Name: "app", Path: `C:\Apps\Browser.exe`, On: false})
	if s := emit("apps"); s.Error != nil || s.Mode != "only" || len(s.Apps) != 3 || !s.Apps[0].On || s.Apps[1].On || !s.Apps[2].System || !strings.HasPrefix(s.Apps[0].Icon, "data:image/png;base64,") {
		t.Fatal("приложения")
	}
	a.view.Downloads = []download{{Name: "Документы.zip", Size: 18400000, Done: 0.64, Speed: 41.2e6, Streams: 6, State: "run"}, {Name: "Инструкция.pdf", Size: 1450000, Done: 1, State: "done", Note: "проверено"}}
	if s := emit("downloads"); s.Error != nil || s.Downloads[0].Streams != 6 {
		t.Fatal("загрузки")
	}
}
