package desktop

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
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
