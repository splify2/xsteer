package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/splify2/xsteer/xlink"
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

func (s *Network) issueTLS(root Key, m *Member, signer ...ed25519.PrivateKey) error {
	if m.TLSPublic == (Key{}) || verifyKey(root) != s.Root || !xlink.ValidSNI(s.SNI) {
		return denied
	}
	var key ed25519.PrivateKey
	var err error
	if s.Previous != (Key{}) {
		if len(signer) == 0 || len(signer[0]) != ed25519.PrivateKeySize {
			return denied
		}
		key = slices.Clone(signer[0])
	} else {
		key, err = tunnelIssuer(root)
	}
	if err != nil {
		return err
	}
	defer clear(key)
	now := time.Now()
	if len(s.TLSCA) == 0 {
		ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "xnode TLS CA"}, IsCA: true, BasicConstraintsValid: true, MaxPathLen: 1, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0)}
		s.TLSCA, err = x509.CreateCertificate(rand.Reader, ca, ca, key.Public(), key)
		if err != nil {
			return err
		}
	}
	ca, err := x509.ParseCertificate(s.TLSCA)
	if err != nil || ca.MaxPathLenZero {
		return denied
	}
	issuer := &x509.Certificate{Subject: pkix.Name{CommonName: "xnode " + m.ID}, IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(30 * 24 * time.Hour), PermittedDNSDomainsCritical: true}
	for _, name := range s.tlsNames(m) {
		if ip, err := netip.ParseAddr(name); err == nil {
			issuer.PermittedIPRanges = append(issuer.PermittedIPRanges, &net.IPNet{IP: ip.AsSlice(), Mask: net.CIDRMask(ip.BitLen(), ip.BitLen())})
		} else {
			issuer.PermittedDNSDomains = append(issuer.PermittedDNSDomains, name)
		}
	}
	if len(issuer.PermittedDNSDomains) == 0 {
		issuer.ExcludedDNSDomains = []string{""}
	}
	if len(issuer.PermittedIPRanges) == 0 {
		for _, cidr := range []string{"0.0.0.0/0", "::/0"} {
			_, subnet, _ := net.ParseCIDR(cidr)
			issuer.ExcludedIPRanges = append(issuer.ExcludedIPRanges, subnet)
		}
	}
	m.TLSCert, err = x509.CreateCertificate(rand.Reader, issuer, ca, ed25519.PublicKey(m.TLSPublic[:]), key)
	m.ServerName = s.SNI[0]
	return err
}

func (m Member) verifyTLS(roots *x509.CertPool, names []string, local bool) error {
	cert, err := x509.ParseCertificate(m.TLSCert)
	if err != nil {
		return err
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || !bytes.Equal(pub, m.TLSPublic[:]) || !cert.IsCA || !cert.MaxPathLenZero || cert.KeyUsage != x509.KeyUsageCertSign || !slices.Equal(cert.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) || !cert.PermittedDNSDomainsCritical || m.ServerName != names[0] {
		return denied
	}
	actual := slices.Clone(cert.PermittedDNSDomains)
	for _, ip := range cert.PermittedIPRanges {
		ones, bits := ip.Mask.Size()
		if ones != bits {
			return denied
		}
		actual = append(actual, ip.IP.String())
	}
	if len(actual) != len(names) {
		return denied
	}
	for _, name := range names {
		if !slices.Contains(actual, name) {
			return denied
		}
	}
	opts := x509.VerifyOptions{Roots: roots}
	// Снимок на диске после долгого простоя нужен для получения нового
	// издателя. Просроченный ключ никогда не используется в рукопожатии.
	if local && time.Now().After(cert.NotAfter) {
		opts.CurrentTime = cert.NotAfter.Add(-time.Second)
	}
	_, err = cert.Verify(opts)
	return err
}

type serverLeaves struct {
	issuer []byte
	renew  time.Time
	leaves map[string]*tls.Certificate
}

func (n *Node) prepareTLS(s *Network) (*serverLeaves, error) {
	m := s.member(n.id)
	if m == nil || n.data.TLSPrivate == (Key{}) || m.TLSPublic != verifyKey(n.data.TLSPrivate) {
		return nil, denied
	}
	now := time.Now()
	if old := n.leaves.Load(); old != nil && bytes.Equal(old.issuer, m.TLSCert) && now.Before(old.renew) {
		return old, nil
	}
	issuer, err := x509.ParseCertificate(m.TLSCert)
	if err != nil {
		return nil, err
	}
	set := &serverLeaves{issuer: m.TLSCert, leaves: make(map[string]*tls.Certificate), renew: now.Add(16 * time.Hour)}
	if !issuer.NotAfter.After(now) {
		return set, nil
	}
	names := s.tlsNames(m)
	if s.Serial == 0 {
		names = s.SNI
	}
	signer := signing(n.data.TLSPrivate)
	defer clear(signer)
	for _, name := range names {
		tmpl := &x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(24 * time.Hour)}
		if issuer.NotAfter.Before(tmpl.NotAfter) {
			tmpl.NotAfter = issuer.NotAfter
		}
		if ip := net.ParseIP(name); ip != nil {
			// RFC 6066 §3. Только первичная регистрация на главной ноде.
			if s.Serial == 0 || m.ID != s.Main {
				continue
			}
			tmpl.IPAddresses = []net.IP{ip}
		} else {
			tmpl.DNSNames = []string{name}
			for _, r := range s.Retiring {
				if r.Name == name && r.Until < tmpl.NotAfter.Unix() {
					tmpl.NotAfter = time.Unix(r.Until, 0)
				}
			}
			if !tmpl.NotAfter.After(now) {
				continue
			}
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, pub, signer)
		if err != nil {
			return nil, err
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		pair := &tls.Certificate{Certificate: [][]byte{der, m.TLSCert}, PrivateKey: priv, Leaf: leaf}
		if len(tmpl.IPAddresses) > 0 {
			name = ""
		}
		set.leaves[name] = pair
	}
	return set, nil
}
func (n *Node) certificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	set := n.leaves.Load()
	if set != nil {
		if cert := set.leaves[strings.ToLower(hello.ServerName)]; cert != nil && time.Now().Before(cert.Leaf.NotAfter) {
			return cert, nil
		}
	}
	return nil, denied
}
func (s *Network) reissue(k Key, names []string, signer ...ed25519.PrivateKey) error {
	if !xlink.ValidSNI(names) {
		return denied
	}
	s.SNI = names
	for i := range s.Members {
		if err := s.issueTLS(k, &s.Members[i], signer...); err != nil {
			return err
		}
	}
	s.selectDefaults(names)
	return s.sign(k)
}
func (s *Network) selectDefaults(names []string) {
	for i, t := range s.Tokens {
		if !slices.Contains(names, t.SNI) {
			s.Tokens[i].SNI = names[0]
		}
	}
}

// Управляющая нода получает только открытые сертификаты и каталог.
// Главная использует уже проверенные ключи участников своего снимка.
type tlsRequest struct {
	Names    []string
	Retiring []retiringName
}

type tlsUpdate struct {
	Roster []byte
	Serial uint64
	Certs  [][]byte
	Signed []byte
}

func (n *Node) signTLSRequest(s Network, msg []byte) []byte {
	var req tlsRequest
	if s.Main != n.id || json.Unmarshal(msg, &req) != nil {
		return nil
	}
	s.SNI, s.Retiring = req.Names, req.Retiring
	if !s.validRetiring() {
		return nil
	}
	n.mu.Lock()
	k, err := n.root()
	n.mu.Unlock()
	if err != nil {
		return nil
	}
	s = s.clone()
	if s.reissue(k, req.Names, n.tlsSigner()) != nil {
		return nil
	}
	out := tlsUpdate{Signed: s.Signed, Serial: s.Serial, Roster: s.Roster}
	for _, m := range s.Members {
		out.Certs = append(out.Certs, m.TLSCert)
	}
	b, _ := json.Marshal(out)
	return b
}
func (n *Node) refreshTLS(s *Network, names []string) error {
	if !xlink.ValidSNI(names) {
		return denied
	}
	if s.Main == n.id {
		k, err := n.root()
		if err != nil {
			return signingError
		}
		return s.reissue(k, names, n.tlsSigner())
	}
	msg, _ := json.Marshal(tlsRequest{names, s.Retiring})
	b, err := meshRPC(*s.member(s.Main), s.TLSCA, n.data.Private, n.trust(s), signTLS, msg)
	var update tlsUpdate
	if err != nil || json.Unmarshal(b, &update) != nil || len(update.Certs) != len(s.Members) || update.Serial <= s.Serial {
		return signingError
	}
	s.SNI, s.Signed, s.Roster = names, update.Signed, update.Roster
	s.Serial = update.Serial
	for i, der := range update.Certs {
		s.Members[i].TLSCert = der
		s.Members[i].ServerName = names[0]
	}
	s.selectDefaults(names)
	return s.validate()
}
func (n *Node) renewTLS(ctx context.Context) {
	timer := time.NewTicker(time.Hour)
	defer timer.Stop()
	for {
		n.mu.Lock()
		s := &n.data.Network
		refresh := false
		if s.Manager == n.id {
			for _, r := range s.Retiring {
				if r.Until <= now() {
					refresh = true
				}
			}
			for _, m := range s.Members {
				issuer, err := x509.ParseCertificate(m.TLSCert)
				if err == nil && time.Until(issuer.NotAfter) < 7*24*time.Hour {
					refresh = true
					break
				}
			}
		}
		if set, err := n.prepareTLS(s); err == nil {
			n.leaves.Store(set)
		}
		n.mu.Unlock()
		if refresh {
			n.change("система", "Продление TLS", "", func(s *Network) error {
				s.Retiring = slices.DeleteFunc(s.Retiring, func(r retiringName) bool { return r.Until <= now() })
				return n.refreshTLS(s, s.SNI)
			})
		}
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
}
