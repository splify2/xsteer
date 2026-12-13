package desktop

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/splify2/xsteer/service"
)

func TestПодписанноеОбновление(t *testing.T) {
	st := local(t, true)
	const data = "пакет для стенда"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, data) }))
	defer server.Close()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	pin := base64.StdEncoding.EncodeToString(pub)
	m := Package{Build: 2, Arch: runtime.GOARCH, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(data))), URL: server.URL}
	m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, m.message()))
	b, _ := json.Marshal(m)
	if _, e := ParsePackage(b, pin, 2); e == nil {
		t.Fatal("повтор версии")
	}
	if _, e := ParsePackage(b, "", 1); e == nil {
		t.Fatal("нет ключа")
	}
	path := filepath.Join(t.TempDir(), "file")
	if e := m.https(t.Context(), path, server.Client().Transport); e != nil {
		t.Fatal(e)
	}
	if _, e := service.Publish(st.dir, path); e != nil {
		t.Fatal(e)
	}
	if e := service.PublishUpdate(st.dir, path, b, pin); e != nil {
		t.Fatal(e)
	}
	c, k, e := st.p.Open()
	if e != nil {
		t.Fatal(e)
	}
	defer k.Wipe()
	src, e := service.Sources(c, k, false)
	if e != nil {
		t.Fatal(e)
	}
	if r, e := service.Latest(t.Context(), src, "windows-"+runtime.GOARCH, pin, 1); e != nil || r.Build != 2 {
		t.Fatal(e)
	}
	dir := t.TempDir()
	dest, e := st.p.FetchUpdate(t.Context(), b, pin, 1, dir, true)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(dest, []byte("замена"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = st.p.FetchUpdate(t.Context(), b, pin, 1, dir, true); e == nil {
		t.Fatal("подмена содержимого")
	}
	m.Build++
	b, _ = json.Marshal(m)
	if _, e = ParsePackage(b, pin, 1); e == nil {
		t.Fatal("подмена манифеста")
	}
}

func TestSignManifestScript(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil || runtime.GOOS == "windows" {
		t.Skip("нужен OpenSSL и sh")
	}
	pub, private, _ := ed25519.GenerateKey(nil)
	der, _ := x509.MarshalPKCS8PrivateKey(private)
	key := filepath.Join(t.TempDir(), "update.pem")
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	pin := base64.StdEncoding.EncodeToString(pub)
	cmd := exec.Command("sh", "../../packaging/windows/sign-manifest.sh", runtime.GOARCH, "42", "update_test.go", "https://example.org/setup.exe")
	cmd.Env = append(os.Environ(), "XSTEER_UPDATE_KEY="+key, "UPDATE_PUBLIC_KEY="+pin)
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, raw)
	}
	generic := exec.Command("sh", "../../packaging/sign-xdown.sh", "s2p-example", "42", "update_test.go")
	generic.Env = cmd.Env
	signed, err := generic.CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, signed)
	}
	rel, err := service.VerifyRelease(signed, pin)
	if err != nil || rel.Target != "s2p-example" || rel.Build != 42 {
		t.Fatal(rel, err)
	}
	signed[12] ^= 1
	if _, err = service.VerifyRelease(signed, pin); err == nil {
		t.Fatal("подмена цели")
	}
	m, err := ParsePackage(raw, pin, 41)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.Open("update_test.go")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err = m.Verify(file); err != nil {
		t.Fatal(err)
	}
}
