// Package bootstrap выполняет первичную настройку без передачи секрета устройства.
package bootstrap

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/invite"
	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/service"
	"github.com/splify2/xsteer/transport"
	"github.com/splify2/xsteer/xlink"
)

var (
	ErrClock       = errors.New("срок действия подписанного списка нод ещё не начался")
	ErrAccess      = errors.New("нода не подтвердила параметры сети")
	ErrCertificate = errors.New("не удалось проверить сертификат ноды")
	ErrToken       = errors.New("приглашение недействительно, израсходовано или отозвано")
	ErrUnavailable = errors.New("нода недоступна, повторите позже")
)

func connectionError(err error) error {
	var cert *tls.CertificateVerificationError
	if errors.Is(err, ErrCertificate) || errors.As(err, &cert) {
		return ErrCertificate
	}
	return ErrUnavailable
}

var be = binary.BigEndian

type Entry struct {
	Name    string
	Key     [32]byte
	Address netip.AddrPort
	Modes   byte
}

func Verify(root [32]byte, b []byte, now uint64) ([]Entry, error) {
	trust := provider.Trust{Root: root}
	d, e := xlink.Verify(b, trust, now)
	if e != nil {
		// Время начала XSN учитываем только для сообщения об отказе
		// и только если подпись и все поля списка корректны.
		if len(b) >= 12 {
			if start := be.Uint64(b[4:]); start > now {
				if _, err := xlink.Verify(b, trust, start); err == nil {
					return nil, ErrClock
				}
			}
		}
		return nil, ErrAccess
	}
	var out []Entry
	keys := map[[32]byte]bool{}
	for _, v := range d.Nodes {
		if keys[v.Key] {
			return nil, ErrAccess
		}
		keys[v.Key] = true
		out = append(out, Entry{v.Name, v.Key, v.Addr, v.Modes})
	}
	return out, nil
}

// Post никогда не переходит по перенаправлениям и не возвращает наружу URL из ошибки HTTP.
func Post(ctx context.Context, t invite.Target, path string, body []byte, roots *x509.CertPool) ([]byte, error) {
	cfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
	if t.Pin != [32]byte{} {
		cfg.InsecureSkipVerify = true // Обе ветви проверки выполняются до отправки токена.
		cfg.VerifyConnection = func(c tls.ConnectionState) error {
			if len(c.PeerCertificates) == 0 {
				return ErrCertificate
			}
			leaf := c.PeerCertificates[0]
			if sha256.Sum256(leaf.Raw) == t.Pin {
				return nil
			}
			chain := x509.NewCertPool()
			for _, cert := range c.PeerCertificates[1:] {
				chain.AddCert(cert)
			}
			if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: chain, DNSName: t.Address.Addr().String(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
				return ErrCertificate
			}
			return nil
		}
	}
	tr := &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}
	client := http.Client{Transport: tr, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, e := http.NewRequestWithContext(ctx, "POST", "https://"+t.Address.String()+path, bytes.NewReader(append(t.Token[:], body...)))
	if e != nil {
		return nil, ErrAccess
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, e := client.Do(req)
	if e != nil {
		return nil, connectionError(e)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusGone {
		return nil, ErrToken
	}
	if resp.StatusCode != 200 {
		return nil, ErrUnavailable
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, (2<<20)+1))
	if e != nil || len(b) > 2<<20 {
		return nil, ErrAccess
	}
	return b, nil
}

func Import(ctx context.Context, link, pin string, roots *x509.CertPool) ([]byte, error) {
	kind, b, e := invite.Open(link, pin)
	if e != nil {
		return nil, e
	}
	if kind == invite.Device {
		c, s, e := conf.Parse(b, conf.RoleSpoke)
		if e != nil {
			return nil, invite.ErrLink
		}
		defer s.Wipe()
		if !c.Provider {
			return nil, invite.ErrLink
		}
		if _, e = c.Trust.Local(s.Priv, false, provider.Tun, uint64(time.Now().Unix())); e != nil {
			return nil, invite.ErrLink
		}
		return b, nil
	}
	if kind != invite.Bootstrap {
		return nil, invite.ErrLink
	}
	target, e := invite.ParseTarget(b)
	if e != nil {
		return nil, e
	}
	key, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		return nil, e
	}
	pub := [32]byte(key.PublicKey().Bytes())
	r, e := Post(ctx, target, "/v2/bootstrap", pub[:], roots)
	if e != nil {
		return nil, e
	}
	if len(r) < 38 || (string(r[:4]) != "XSB2" && string(r[:4]) != "XSB3") || [32]byte(r[4:]) != target.Root || len(r) < 38+int(r[37]) {
		return nil, ErrAccess
	}
	label := string(r[38 : 38+int(r[37])])
	if len(label) > 64 || !utf8.ValidString(label) || strings.ContainsAny(label, "\r\n\x00") {
		return nil, ErrAccess
	}
	list := r[38+int(r[37]):]
	index := r[36] & 0x3f
	sniIndex := 0
	if r[3] == '3' {
		if len(list) == 0 || r[36]&15 != 0 {
			return nil, ErrAccess
		}
		index, list = list[0], list[1:]
		if r[36]&0x20 != 0 {
			if len(list) == 0 {
				return nil, ErrAccess
			}
			sniIndex, list = int(list[0]), list[1:]
		}
	}
	var ca []byte
	if r[36]&0x40 != 0 {
		if len(list) < 2 {
			return nil, ErrAccess
		}
		size := int(be.Uint16(list))
		if size == 0 || size > len(list)-2 {
			return nil, ErrAccess
		}
		ca, list = list[2:2+size], list[2+size:]
	}
	nodes, e := Verify(target.Root, list, uint64(time.Now().Unix()))
	if e != nil {
		return nil, e
	}
	if int(index) >= len(nodes) {
		return nil, ErrAccess
	}
	hub := nodes[index]
	if hub.Modes&1 == 0 {
		return nil, ErrAccess
	}
	cfg := &conf.Conf{Provider: true, TLSName: hub.Address.Addr().String(), TLSCA: ca, Transport: "auto", Addr: 0x0a4d0002, AddrPlen: 24, Trust: provider.Trust{Root: target.Root},
		Peers: []conf.Peer{{Pub: hub.Key, Endpoint: hub.Address.Addr().String(), EndpointPort: int(hub.Address.Port()), Allowed: []conf.Allowed{{Net: 0x0a4d0000, Mask: 0xffffff00, Plen: 24}}}}}
	sec := &conf.Secrets{HasPriv: true, Priv: [32]byte(key.Bytes())}
	defer sec.Wipe()
	cfg.TokenLabel, cfg.SignedNodes = label, list
	enrollment := hub
	var initialIP bool
	if r[3] == '3' && r[36]&0x20 != 0 {
		d, err := xlink.Verify(list, cfg.Trust, uint64(time.Now().Unix()))
		if err != nil || !xlink.ValidSNI(d.SNI) || sniIndex >= len(d.SNI) || sha256.Sum256(ca) != d.CAHash {
			return nil, ErrAccess
		}
		if d.Serial != 0 {
			m, ok := d.Find(d.Main)
			// При скрытой главной регистрация идёт на выбранной видимой ноде по рабочему имени.
			if ok {
				if m.Modes&1 == 0 {
					return nil, ErrAccess
				}
				enrollment = Entry{m.Name, m.Key, m.Addr, m.Modes}
				initialIP = true
			}
		}
		cfg.SNI = d.SNI[sniIndex]
		cfg.TLSName = cfg.SNI
		mask := ^uint32(0) << (32 - d.Pool.Bits())
		cfg.Peers[0].Allowed = []conf.Allowed{{Net: be.Uint32(d.Pool.Addr().AsSlice()), Mask: mask, Plen: d.Pool.Bits()}}
		if r[36]&0x10 != 0 {
			cfg.Peers[0].Allowed = []conf.Allowed{{}}
			cfg.DNS = []string{"1.1.1.1"}
		}
	} else if list[3] >= '4' {
		return nil, ErrAccess
	}
	if target.Name != "" && hub.Name == "" {
		return nil, ErrAccess
	}
	if hub.Name != "" {
		cfg.Trust.Names = make(map[[32]byte]string)
		found := target.Name == ""
		for _, v := range nodes {
			cfg.Trust.Names[v.Key] = v.Name
			if v.Name == target.Name && v.Address.Addr() == target.Address.Addr() {
				found = true
			}
		}
		if !found {
			return nil, ErrAccess
		}
		cfg.Peers[0].Name = hub.Name
		if cfg.SNI == "" {
			cfg.Peers[0].Allowed = []conf.Allowed{{Net: 0x0a4c0000, Mask: 0xfffe0000, Plen: 15}}
		}
	}
	if err := cfg.ValidateTLS(conf.RoleSpoke); err != nil {
		return nil, ErrAccess
	}
	if r[36]&0x80 != 0 {
		profile, err := conf.Render(cfg, sec)
		return []byte(profile), err
	}
	name := cfg.TLSName
	if initialIP {
		name = enrollment.Address.Addr().String()
	}
	carrier, e := transport.NewClientWithCA(name, cfg.TLSCAFile, cfg.TLSCA)
	if e != nil {
		return nil, ErrAccess
	}
	nc, e := carrier.DialTCP(ctx, &net.Dialer{Timeout: 5 * time.Second}, enrollment.Address.String())
	if e != nil {
		return nil, connectionError(e)
	}
	defer nc.Close()
	stop := context.AfterFunc(ctx, func() { nc.Close() })
	defer stop()
	s, e := noise.Connect(nc, sec.Priv, enrollment.Key, "", cfg.Trust, noise.Channel{Mode: 1, Mask: provider.Link})
	if e != nil {
		return nil, ErrAccess
	}
	defer s.Close()
	nc.SetDeadline(time.Now().Add(10 * time.Second))
	chain, setting, err := service.Enroll(s, cfg.Trust, pub, uint64(time.Now().Unix()))
	if err == nil {
		prefix, e := netip.ParsePrefix(setting)
		if e != nil || !prefix.Addr().Is4() {
			return nil, ErrAccess
		}
		cfg.Addr = be.Uint32(prefix.Addr().AsSlice())
		cfg.AddrPlen = prefix.Bits()
		cfg.Trust.Chain = chain
	} else if !errors.Is(err, service.Pending) {
		return nil, ErrAccess
	}

	profile, e := conf.Render(cfg, sec)
	if e != nil {
		return nil, ErrAccess
	}
	return []byte(profile), err
}
