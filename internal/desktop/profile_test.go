package desktop

import (
	"bytes"
	"encoding/json"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
	"github.com/splify2/xsteer/conf"
)

func TestИмпортИХранилище(t *testing.T) {
	key := conf.KeyEncodeURL([32]byte{4})
	link := "xsboot://127.0.0.1:9000?pk=" + key
	code, e := qrcode.NewQRCodeWriter().EncodeWithoutHint(link, gozxing.BarcodeFormat_QR_CODE, 320, 320)
	if e != nil {
		t.Fatal(e)
	}
	var buf bytes.Buffer
	if e = png.Encode(&buf, code); e != nil {
		t.Fatal(e)
	}
	raw, e := ReadImport(&buf)
	if e != nil || raw != link {
		t.Fatal(e)
	}
	p, e := Import(t.Context(), raw, key, nil)
	if e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{raw, raw + "&pk=x", raw + "&root=none", "xsboot://127.0.0.1:0?token=secret", "xs://secret"} {
		if _, e := Import(t.Context(), bad, "", nil); e == nil || strings.Contains(e.Error(), "secret") {
			t.Fatal(e)
		}
	}
	transform := func(b []byte) ([]byte, error) {
		o := bytes.Clone(b)
		for i := range o {
			o[i] ^= 0x55
		}
		return o, nil
	}
	store := Store{filepath.Join(t.TempDir(), "state"), transform, transform}
	if e = store.Save(Vault{Profiles: []Profile{p}}); e != nil {
		t.Fatal(e)
	}
	data, _ := os.ReadFile(store.Path)
	if bytes.Contains(data, []byte("PrivateKey")) {
		t.Fatal("открытый ключевой файл")
	}
	v, e := store.Load()
	if e != nil || v.Profiles[0].Config != p.Config {
		t.Fatal(e)
	}
	if e = os.WriteFile(store.Path, []byte("!"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = store.Load(); e == nil {
		t.Fatal("повреждение не замечено")
	}
}

func TestТокен(t *testing.T) {
	k := conf.KeyEncodeURL([32]byte{2})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.String() != "/.well-known/xsteer/bootstrap" || r.Header.Get("Authorization") != "Bearer abc" {
			t.Error("контракт")
		}
		json.NewEncoder(w).Encode(Network{k, []Node{{"127.0.0.1:8080", k}}})
	}))
	defer server.Close()
	link := "xsboot" + strings.TrimPrefix(server.URL, "https") + "?token=abc"
	p, e := Import(t.Context(), link, k, server.Client())
	if e != nil || strings.Contains(p.Config, "token=") {
		t.Fatal(e)
	}
	if _, e = Import(t.Context(), link, conf.KeyEncodeURL([32]byte{3}), server.Client()); e == nil {
		t.Fatal("подмена корня")
	}
}
func TestМаршруты(t *testing.T) {
	for _, p := range []Policy{{}, {Routes: "::/0"}, {Routes: "0.0.0.0/0"}, {Apps: []string{"\\\\server\\app.exe"}}, {Apps: []string{".."}}} {
		if _, e := p.Prefixes(); e == nil {
			t.Fatal(p)
		}
	}
	routes, e := (Policy{Routes: "10.1.1.4/24, 10.77.0.0/16", Apps: []string{"C:\\Apps\\app.exe"}}).Prefixes()
	if e != nil || len(routes) != 2 || routes[0] != "10.1.1.0/24" {
		t.Fatal(e, routes)
	}
}

func TestНесколькоНод(t *testing.T) {
	root := conf.KeyEncodeURL([32]byte{4})
	invite := func(port, ca string, n byte) Profile {
		p, e := Import(t.Context(), "xsboot://127.0.0.1:"+port+"?pk="+conf.KeyEncodeURL([32]byte{n}), ca, nil)
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	p := invite("80", root, 6)
	if _, _, e := p.TunnelConfig(); e == nil {
		t.Fatal("адрес до регистрации")
	}
	next := invite("81", root, 7)
	m, e := p.AddNodes(next)
	if e != nil || len(m.Nodes) != 2 || m.Config != p.Config {
		t.Fatal(e)
	}
	m.Selected = 1
	cfg, sec, e := m.Open()
	if e != nil {
		t.Fatal(e)
	}
	defer sec.Wipe()
	if cfg.Peers[0].EndpointPort != 81 || cfg.Peers[0].Pub[0] != 7 {
		t.Fatal("выбор ноды")
	}
	if dup, e := m.AddNodes(next); e != nil || len(dup.Nodes) != 2 {
		t.Fatal(e)
	}
	for _, other := range []Profile{invite("81", root, 8), invite("82", conf.KeyEncodeURL([32]byte{10}), 7)} {
		if _, e := m.AddNodes(other); e == nil {
			t.Fatal("подмена ключа")
		}
	}
}

func TestРежимыПриложений(t *testing.T) {
	for _, p := range []Policy{{Mode: "other"}, {Mode: "only"}, {Mode: "except", Apps: []string{"a.exe"}, Full: true}, {Children: true, Routes: "10.0.0.0/8"}, {Mode: "only", Apps: []string{"x.exe"}, Routes: "10.0.0.0/8"}, {Apps: []string{"app.exe"}}} {
		if _, err := p.Prefixes(); err == nil {
			t.Error(p)
		}
	}
	for _, mode := range []string{"only", "except"} {
		var p Policy
		if e := json.Unmarshal([]byte(`{"Mode":"`+mode+`","Apps":["a.exe"],"Children":true}`), &p); e != nil {
			t.Fatal(e)
		}
		if routes, e := p.Prefixes(); e != nil || len(routes) != 0 {
			t.Fatal(routes, e)
		}
	}
}
