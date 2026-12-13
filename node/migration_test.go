package node

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"testing"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
)

// Воспроизводим старый том с единственным IP, включая ограничения
// промежуточного сертификата и подлинную подпись старого формата.
func oldVolume(t *testing.T, cfg Config) ([]byte, []byte, Key) {
	t.Helper()
	n, err := Open(cfg, "", "")
	if err != nil {
		t.Fatal(err)
	}
	k, err := n.root()
	if err != nil {
		t.Fatal(err)
	}
	s := n.data.Network.clone()
	d, err := xlink.Verify(s.Signed, provider.Trust{Root: s.Root}, uint64(now()))
	if err != nil {
		t.Fatal(err)
	}
	d.Serial, d.Main, d.SNI = 0, Key{}, []string{"abcde.net"}
	raw, err := d.Sign(signing(k))
	if err != nil || len(cfg.IP) != len(d.SNI[0]) {
		t.Fatal(err)
	}
	copy(raw[59:], cfg.IP)
	copy(raw[len(raw)-64:], ed25519.Sign(signing(k), raw[:len(raw)-64]))
	s.SNI, s.Signed, s.Serial = []string{cfg.IP}, raw, 0
	m := s.member(n.id)
	m.ServerName = cfg.IP
	issuer, err := x509.ParseCertificate(m.TLSCert)
	if err != nil {
		t.Fatal(err)
	}
	issuer.PermittedDNSDomains = nil
	issuer.ExcludedDNSDomains = []string{""}
	ca, err := x509.ParseCertificate(s.TLSCA)
	if err != nil {
		t.Fatal(err)
	}
	key, err := tunnelIssuer(k)
	if err != nil {
		t.Fatal(err)
	}
	m.TLSCert, err = x509.CreateCertificate(rand.Reader, issuer, ca, ed25519.PublicKey(m.TLSPublic[:]), key)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.validateSnapshot(true); err != nil {
		t.Fatal(err)
	}
	if err = n.save(s); err != nil {
		t.Fatal(err)
	}
	return raw, s.TLSCA, s.Root
}

func TestMigrateIPVolume(t *testing.T) {
	cfg := config(t)
	_, ca, root := oldVolume(t, cfg)
	n, err := Open(cfg, "", "")
	if err != nil {
		t.Fatal(err)
	}
	s := n.data.Network
	if !bytes.Equal(ca, s.TLSCA) || s.Serial != 1 || s.SNI[0] != xlink.DefaultSNI(root) || s.validate() != nil {
		t.Fatal("переход XSN4")
	}
	cfg.SNI = "ignore.on.restart"
	n, err = Open(cfg, "", "")
	if err != nil || n.data.Network.SNI[0] != s.SNI[0] {
		t.Fatal("повторный запуск", err)
	}
}

func legacyProfile(t *testing.T, raw, signed []byte, ip string) []byte {
	t.Helper()
	c, k, err := conf.Parse(raw, conf.RoleSpoke)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Wipe()
	c.SignedNodes, c.SNI, c.TLSName = signed, ip, ip
	profile, err := conf.Render(c, k)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(profile)
}
