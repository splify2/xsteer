package conf

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
)

// ValidateTLS применяется и к профилям, созданным встраивающим кодом без Parse.
func (c *Conf) ValidateTLS(role Role) error {
	client := c.TLSName != "" || c.TLSCAFile != "" || len(c.TLSCA) > 0
	if len(c.TLSCA) > 0 {
		ca, err := x509.ParseCertificate(c.TLSCA)
		if c.TLSCAFile != "" || err != nil || !ca.IsCA {
			return errors.New("TLSCA требует корневой сертификат и несовместим с TLSCAFile")
		}
	}
	hub := c.GetCertificate != nil || c.TLSCertFile != "" || c.TLSKeyFile != ""
	if !c.Provider {
		if client || hub || c.TLSMode != "" || c.RevokedFile != "" {
			return errors.New("внешний TLS и RevokedFile требуют ProviderRoot")
		}
		return nil
	}
	if role == RoleSpoke && len(c.SignedNodes) > 4 && c.SignedNodes[3] >= '4' {
		d, err := xlink.Verify(c.SignedNodes, c.Trust, uint64(time.Now().Unix()))
		if err != nil || c.TLSName != c.SNI || !slices.Contains(d.WorkingNames(c.Trust.Root), c.SNI) || sha256.Sum256(c.TLSCA) != d.CAHash {
			return provider.ErrCert
		}
	}
	if c.TLSMode == "legacy" {
		if client || hub {
			return errors.New("TLSMode = legacy несовместим с параметрами TLS")
		}
		return nil
	}
	if c.TLSMode != "" && c.TLSMode != "required" {
		return errors.New("неизвестный TLSMode")
	}
	if role == RoleHub && (client || c.GetCertificate == nil && (c.TLSCertFile == "" || c.TLSKeyFile == "")) {
		return errors.New("xsteer 2: хабу нужны TLSCertFile и TLSKeyFile")
	}
	if role == RoleSpoke && (hub || c.TLSName == "") {
		return errors.New("xsteer 2: клиенту нужен TLSName")
	}
	return nil
}

// TrustStore публикует неизменяемые снимки. При новом отзыве закрываются
// все сессии предыдущего поколения: отозван может быть и промежуточный CA.
type TrustStore struct {
	mu     sync.Mutex
	path   string
	trust  provider.Trust
	ctx    context.Context
	cancel context.CancelFunc
}

func (c *Conf) OpenTrust() (*TrustStore, error) {
	s := &TrustStore{path: c.RevokedFile, trust: c.Trust}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	if c.RevokedFile != "" {
		if err := s.refresh(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *TrustStore) Snapshot() (provider.Trust, context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.trust, s.ctx
}

func (s *TrustStore) refresh() error {
	f, err := os.Open(s.path)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, ConfMax+1))
	if err != nil || len(b) > ConfMax {
		return errors.New("не удалось прочесть RevokedFile в пределах лимита")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	keys := slices.Clone(s.trust.Revoked)
	for _, line := range strings.Fields(string(b)) {
		key, err := KeyDecode(line)
		if err != nil || key == [32]byte{} {
			return provider.ErrCert
		}
		if !slices.Contains(keys, key) {
			if len(keys) >= 64 {
				return provider.ErrCert
			}
			keys = append(keys, key)
		}
	}
	if len(keys) != len(s.trust.Revoked) {
		s.trust.Revoked = keys
		s.cancel()
		s.ctx, s.cancel = context.WithCancel(context.Background())
	}
	return nil
}

func (s *TrustStore) Watch(ctx context.Context, logf func(string, ...any)) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.refresh(); err != nil {
				logf("RevokedFile: сохраняю прежние запреты: %v", err)
			}
		}
	}
}
