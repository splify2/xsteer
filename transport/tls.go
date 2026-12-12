package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"time"
)

// Одна политика TLS для обоих носителей, в том числе при переходе QUIC → TCP.
// Нулевые значения сохраняют совместимость: удостоверение только внутри xsteer.
type Client struct{ cfg *tls.Config }
type Server struct {
	cfg  *tls.Config
	pair *atomic.Pointer[tls.Certificate]
}

func strictTLS() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{alpn},
		// На TCP отсутствие ALPN само по себе не считается ошибкой TLS.
		VerifyConnection: func(s tls.ConnectionState) error {
			if s.NegotiatedProtocol != alpn {
				return errors.New("TLS: не согласован протокол " + alpn)
			}
			return nil
		},
	}
}

// NewClient проверяет имя и цепочку стандартными средствами Go. Явный
// набор корней заменяет системный: частная сеть доверяет только своему CA.
func NewClient(name, caFile string) (Client, error) {
	return NewClientWithCA(name, caFile, nil)
}

// NewClientWithCA позволяет передать корень прямо из переносимого профиля.
func NewClientWithCA(name, caFile string, der []byte) (Client, error) {
	if len(der) > 0 {
		ca, err := x509.ParseCertificate(der)
		if err != nil || !ca.IsCA || name == "" || caFile != "" {
			return Client{}, errors.New("TLSCA: неверный корень или параметры TLS")
		}
		cfg := strictTLS()
		cfg.ServerName = name
		cfg.RootCAs = x509.NewCertPool()
		cfg.RootCAs.AddCert(ca)
		return Client{cfg}, nil
	}
	if name == "" {
		if caFile != "" {
			return Client{}, errors.New("TLSCAFile требует TLSName")
		}
		return Client{}, nil
	}
	cfg := strictTLS()
	cfg.ServerName = name
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return Client{}, fmt.Errorf("TLSCAFile: %w", err)
		}
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(pem) {
			return Client{}, errors.New("TLSCAFile: нет сертификатов PEM")
		}
	}
	return Client{cfg}, nil
}

// Оба слушателя видят одну пару. Неудачная замена не затрагивает рабочую.
func NewServer(certFile, keyFile string) (Server, error) {
	if certFile == "" && keyFile == "" {
		return Server{}, nil
	}
	s := Server{cfg: strictTLS(), pair: new(atomic.Pointer[tls.Certificate])}
	s.cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return s.pair.Load(), nil
	}
	if err := s.reload(certFile, keyFile); err != nil {
		return Server{}, err
	}
	return s, nil
}

func (s Server) reload(certFile, keyFile string) error {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("сертификат и ключ TLS хаба: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return errors.New("сертификат TLS хаба недействителен на текущую дату")
	}
	pair.Leaf = leaf
	s.pair.Store(&pair)
	return nil
}

func (s Server) Watch(ctx context.Context, certFile, keyFile string, logf func(string, ...any)) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	var warned time.Time
	for {
		end := s.pair.Load().Leaf.NotAfter
		if time.Until(end) <= 7*24*time.Hour && !end.Equal(warned) {
			logf("срок сертификата TLS хаба истекает %s", end.UTC())
			warned = end
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.reload(certFile, keyFile); err != nil {
				logf("обновление TLS: %v; сохраняю прежнюю пару", err)
			}
		}
	}
}

// ForPeer сохраняет политику и корни TLS, меняя имя на IP из подписанного каталога.
func (c Client) ForPeer(addr netip.Addr) Client {
	if c.cfg == nil {
		return c
	}
	cfg := c.cfg.Clone()
	cfg.ServerName = addr.String()
	return Client{cfg}
}

func (c Client) DialTCP(ctx context.Context, d *net.Dialer, addr string) (net.Conn, error) {
	if c.cfg == nil {
		return d.DialContext(ctx, "tcp", addr)
	}
	dialer := tls.Dialer{NetDialer: d, Config: c.cfg}
	return dialer.DialContext(ctx, "tcp", addr)
}

// WrapTCP откладывает TLS до первого чтения: рукопожатие попадает под
// предел одновременных соединений и срок чтения, заданные хабом.
func (s Server) WrapTCP(ln net.Listener) net.Listener {
	if s.cfg == nil {
		return ln
	}
	return tls.NewListener(ln, s.cfg)
}

// ManagedServer использует один снимок сертификатов xnode для TCP и QUIC.
func ManagedServer(get func(*tls.ClientHelloInfo) (*tls.Certificate, error)) Server {
	cfg := strictTLS()
	cfg.GetCertificate = get
	return Server{cfg: cfg}
}
