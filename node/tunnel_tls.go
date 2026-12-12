package node

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"time"
)

// CA внешнего TLS независим от сертификатов панели. Ключ CA выводится
// только на главной ноде. У каждого хаба свой локальный ключ TLS.
func tunnelIssuer(root Key) (ed25519.PrivateKey, error) {
	seed, err := hkdf.Key(sha256.New, root[:], nil, "xnode/2 TLS CA", ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	return ed25519.NewKeyFromSeed(seed), nil
}

func (s *Network) issueTLS(root Key, m *Member) error {
	if m.TLSPublic == (Key{}) || verifyKey(root) != s.Root {
		return denied
	}
	key, err := tunnelIssuer(root)
	if err != nil {
		return err
	}
	defer clear(key)
	now := time.Now()
	if len(s.TLSCA) == 0 {
		ca := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "xnode TLS CA"},
			IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
			KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0),
		}
		s.TLSCA, err = x509.CreateCertificate(rand.Reader, ca, ca, key.Public(), key)
		if err != nil {
			return err
		}
	}
	ca, err := x509.ParseCertificate(s.TLSCA)
	if err != nil {
		return err
	}
	cert := &x509.Certificate{
		IPAddresses: []net.IP{m.Address.Addr().AsSlice()},
		KeyUsage:    x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		NotBefore: now.Add(-time.Hour), NotAfter: ca.NotAfter,
	}
	m.TLSCert, err = x509.CreateCertificate(rand.Reader, cert, ca, ed25519.PublicKey(m.TLSPublic[:]), key)
	return err
}

func (m Member) verifyTLS(roots *x509.CertPool) error {
	cert, err := x509.ParseCertificate(m.TLSCert)
	if err != nil {
		return err
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || !bytes.Equal(pub, m.TLSPublic[:]) {
		return denied
	}
	_, err = cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: m.Address.Addr().String()})
	return err
}

func (n *Node) installTLS(m Member) error {
	if n.data.TLSPrivate == (Key{}) || m.TLSPublic != verifyKey(n.data.TLSPrivate) {
		return denied
	}
	key, err := x509.MarshalPKCS8PrivateKey(signing(n.data.TLSPrivate))
	if err != nil {
		return err
	}
	defer clear(key)
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.TLSCert})
	b = append(b, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})...)
	defer clear(b)
	return write(n.path("hub.pem"), b)
}
