package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/splify2/xsteer/invite"
	"github.com/splify2/xsteer/node"
)

// Публичный HTTP-интерфейс не меняется. Локальная проверка использует
// сертификаты своего тома, работает и до выдачи публичного листа.
func healthcheck(c node.Config) error {
	roots := x509.NewCertPool()
	for _, file := range []string{"fallback.pem", "public.pem"} {
		b, _ := os.ReadFile(filepath.Join(c.Dir, file))
		roots.AppendCertsFromPEM(b)
		clear(b)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	tr := &http.Transport{TLSClientConfig: &tls.Config{ServerName: c.IP, RootCAs: roots, MinVersion: tls.VersionTLS13}}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/", c.HTTPS), nil)
	if err != nil {
		return err
	}
	res, err := tr.RoundTrip(req)
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/html") {
		return errors.New("панель не готова")
	}
	hub, err := new(net.Dialer).DialContext(ctx, "tcp4", fmt.Sprintf("127.0.0.1:%d", c.Hub))
	if err != nil {
		return err
	}
	return hub.Close()
}

// Ссылка и PIN поступают по stdin в одноразовый контейнер. Даже при
// пустом или оборванном вводе join не создаёт независимую сеть.
func readJoin(in io.Reader) (string, string, error) {
	r := bufio.NewReader(io.LimitReader(in, int64(invite.MaxLength)+132))
	link, e := r.ReadString('\n')
	if e != nil {
		return "", "", invite.ErrLink
	}
	pin, e := r.ReadString('\n')
	link, pin = strings.TrimSpace(link), strings.TrimSuffix(pin, "\n")
	if e != nil || !strings.HasPrefix(link, invite.Prefix) || len(link) > invite.MaxLength || len(pin) > 128 {
		return "", "", invite.ErrLink
	}
	return link, pin, nil
}
