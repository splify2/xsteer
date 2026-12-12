package node

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"
)

type Certificates struct {
	mu               sync.RWMutex
	cfg              Config
	active, fallback *tls.Certificate
	status           string
	path, challenge  string
	client           *http.Client
}

func (c *Certificates) Present(_ context.Context, ch acme.Challenge) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.path, c.challenge = ch.HTTP01ResourcePath(), ch.KeyAuthorization
	return nil
}
func (c *Certificates) CleanUp(_ context.Context, _ acme.Challenge) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.path, c.challenge = "", ""
	return nil
}
func (c *Certificates) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.RLock()
	path, answer := c.path, c.challenge
	c.mu.RUnlock()
	if r.Method != "GET" || r.URL.Path != path || answer == "" {
		http.NotFound(w, r)
		return
	}
	io.WriteString(w, answer)
}
func (c *Certificates) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.active != nil && time.Now().Before(c.active.Leaf.NotAfter) {
		return c.active, nil
	}
	return c.fallback, nil
}
func (c *Certificates) pin() Key {
	x, _ := c.get(nil)
	if x == c.fallback {
		return sha256.Sum256(x.Certificate[0])
	}
	return Key{}
}
func (c *Certificates) describe() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.status
}
func readKey(path string) (*ecdsa.PrivateKey, error) {
	b, e := os.ReadFile(path)
	if e == nil {
		return x509.ParseECPrivateKey(b)
	}
	if !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return nil, e
	}
	b, e = x509.MarshalECPrivateKey(k)
	if e != nil {
		return nil, e
	}
	return k, write(path, b)
}
func pair(b []byte, ip string) (*tls.Certificate, error) {
	p, e := tls.X509KeyPair(b, b)
	if e != nil {
		return nil, e
	}
	p.Leaf, e = x509.ParseCertificate(p.Certificate[0])
	if e != nil || p.Leaf.VerifyHostname(ip) != nil || time.Now().Before(p.Leaf.NotBefore) || !time.Now().Before(p.Leaf.NotAfter) {
		return nil, denied
	}
	return &p, nil
}
func pemPair(chain []byte, key *ecdsa.PrivateKey) []byte {
	der, _ := x509.MarshalECPrivateKey(key)
	return append(chain, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})...)
}
func certificates(cfg Config) (*Certificates, error) {
	c := &Certificates{cfg: cfg, client: &http.Client{Timeout: 20 * time.Second}}
	path := filepath.Join(cfg.Dir, "fallback.pem")
	b, _ := os.ReadFile(path)
	var e error
	if c.fallback, e = pair(b, cfg.IP); e != nil {
		k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			return nil, e
		}
		sn, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if e != nil {
			return nil, e
		}
		t := &x509.Certificate{SerialNumber: sn, IPAddresses: []net.IP{net.ParseIP(cfg.IP)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(2, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, e := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
		if e != nil {
			return nil, e
		}
		b = pemPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), k)
		if e = write(path, b); e != nil {
			return nil, e
		}
		if c.fallback, e = pair(b, cfg.IP); e != nil {
			return nil, e
		}
	}
	b, _ = os.ReadFile(filepath.Join(cfg.Dir, "public.pem"))
	c.active, _ = pair(b, cfg.IP)
	c.status = "Самоподписанный сертификат, закрепление в ссылке"
	if c.active != nil {
		c.status = "Публичный сертификат до " + c.active.Leaf.NotAfter.UTC().Format(time.RFC3339)
	}
	return c, nil
}
func (c *Certificates) obtain(ctx context.Context) error {
	account, e := readKey(filepath.Join(c.cfg.Dir, "account.key"))
	if e != nil {
		return e
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return e
	}
	client := acmez.Client{Client: &acme.Client{Directory: c.cfg.Directory, HTTPClient: c.client}, ChallengeSolvers: map[string]acmez.Solver{"http-01": c}}
	acc, e := client.NewAccount(ctx, acme.Account{TermsOfServiceAgreed: true, PrivateKey: account})
	if e != nil {
		return e
	}
	csr, e := acmez.NewCSR(key, []string{c.cfg.IP})
	if e != nil {
		return e
	}
	params, e := acmez.OrderParametersFromCSR(acc, csr)
	if e != nil {
		return e
	}
	params.Profile = "shortlived"
	chain, e := client.ObtainCertificate(ctx, params)
	if e != nil {
		return e
	}
	if len(chain) == 0 {
		return denied
	}
	b := pemPair(chain[0].ChainPEM, key)
	x, e := pair(b, c.cfg.IP)
	if e != nil {
		return e
	}
	if e = write(filepath.Join(c.cfg.Dir, "public.pem"), b); e != nil {
		return e
	}
	c.mu.Lock()
	c.active = x
	c.status = "Публичный сертификат до " + x.Leaf.NotAfter.UTC().Format(time.RFC3339)
	c.mu.Unlock()
	return nil
}
func (c *Certificates) renew(ctx context.Context) {
	if c.cfg.Directory == "off" {
		return
	}
	for ctx.Err() == nil {
		x, _ := c.get(nil)
		if x == c.fallback || time.Until(x.Leaf.NotAfter) < x.Leaf.NotAfter.Sub(x.Leaf.NotBefore)/3 {
			attempt, cancel := context.WithTimeout(ctx, 2*time.Minute)
			e := c.obtain(attempt)
			cancel()
			if e != nil && ctx.Err() == nil {
				msg := "ACME не выдал сертификат. Проверьте публичный IPv4, доступность TCP 80 и часы. Повтор через 15 минут."
				if c.pin() != (Key{}) {
					msg += " Используется самоподписанный сертификат."
				}
				c.mu.Lock()
				c.status = msg
				c.mu.Unlock()
				log.Print(msg)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(15 * time.Minute):
		}
	}
}
