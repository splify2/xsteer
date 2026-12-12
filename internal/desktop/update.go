package desktop

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/splify2/xsteer/service"
)

type Package struct {
	Build                        uint64
	Arch, SHA256, Signature, URL string
}

func (m Package) message() []byte {
	return fmt.Appendf(nil, "xsteer/windows/v1\n%s\n%d\n%s\n%s\n", m.Arch, m.Build, m.SHA256, m.URL)
}

func ParsePackage(data []byte, pin string, current uint64) (Package, error) {
	var m Package
	key, e := base64.StdEncoding.Strict().DecodeString(pin)
	if e != nil || len(key) != ed25519.PublicKeySize {
		return m, errors.New("в сборке отсутствует открытый ключ обновлений")
	}
	if len(data) > 8192 || json.Unmarshal(data, &m) != nil || m.Arch != runtime.GOARCH || m.Build <= current || strings.ContainsAny(m.URL, "\r\n") {
		return m, errors.New("проверьте версию и архитектуру пакета")
	}
	if _, e = objectID(m.SHA256); e != nil {
		return m, e
	}
	sig, e := base64.StdEncoding.DecodeString(m.Signature)
	if e != nil || !ed25519.Verify(key, m.message(), sig) {
		return m, errors.New("подпись пакета не прошла проверку")
	}
	return m, nil
}

func (m Package) Verify(r io.Reader) error {
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(r, service.Limit+1))
	id, err := objectID(m.SHA256)
	if e != nil || err != nil || n < 1 || n > service.Limit || id != [32]byte(h.Sum(nil)) {
		return errors.New("пакет повреждён или превышает ограничение размера")
	}
	return nil
}

// FetchUpdate принимает только подписанный манифест. Служба не получает
// путь к установщику и не запускает от имени SYSTEM файлы пользователя.
func (p Profile) FetchUpdate(ctx context.Context, data []byte, pin string, current uint64, dir string, viaHub bool) (string, error) {
	m, e := ParsePackage(data, pin, current)
	if e != nil {
		return "", e
	}
	id, _ := objectID(m.SHA256)
	if e = os.MkdirAll(dir, 0700); e != nil {
		return "", e
	}
	path := filepath.Join(dir, fmt.Sprintf("xsteer-%d-%x.exe", m.Build, id))
	if _, e = os.Stat(path); errors.Is(e, os.ErrNotExist) {
		if viaHub {
			e = p.Download(ctx, id, path)
		} else {
			e = m.https(ctx, path, nil)
		}
		if e != nil {
			return "", e
		}
	}
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	if e = m.Verify(f); e != nil {
		return "", e
	}
	return path, nil
}

func (m Package) https(ctx context.Context, path string, tr http.RoundTripper) error {
	u, e := url.Parse(m.URL)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return errors.New("в пакете нет подходящей ссылки HTTPS")
	}
	req, e := http.NewRequestWithContext(ctx, "GET", m.URL, nil)
	if e != nil {
		return e
	}
	cl := http.Client{Transport: tr, Timeout: 5 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := cl.Do(req)
	if e != nil {
		return errors.New("ошибка подключения по HTTPS")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return errors.New("сервер не выдал пакет")
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".update-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	e = m.Verify(io.TeeReader(res.Body, f))
	if e = errors.Join(e, f.Close()); e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}
