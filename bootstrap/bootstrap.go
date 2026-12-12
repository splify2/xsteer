// Package bootstrap выполняет первичную настройку без передачи секрета устройства.
package bootstrap

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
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
)

var ErrAccess = errors.New("нет доступа к ноде, проверьте сертификат и приглашение")
var be = binary.BigEndian

type Entry struct {
	Key     [32]byte
	Address netip.AddrPort
	Modes   byte
}

func Verify(root [32]byte, b []byte, now uint64) ([]Entry, error) {
	if len(b) < 132 || len(b) > 468 || (len(b)-84)%48 != 0 || string(b[:4]) != "XSN2" || now < be.Uint64(b[4:]) || now >= be.Uint64(b[12:]) || !ed25519.Verify(root[:], b[:len(b)-64], b[len(b)-64:]) {
		return nil, ErrAccess
	}
	var out []Entry
	for p := b[20 : len(b)-64]; len(p) > 0; p = p[48:] {
		addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[32:])), be.Uint16(p[36:]))
		if addr.Port() == 0 || addr.Addr().IsUnspecified() || addr.Addr().IsMulticast() || p[38] == 0 || p[38] > 3 || p[39] > 100 || [32]byte(p) == [32]byte{} {
			return nil, ErrAccess
		}
		for _, v := range out {
			if v.Address == addr || v.Key == [32]byte(p) {
				return nil, ErrAccess
			}
		}
		out = append(out, Entry{[32]byte(p), addr, p[38]})
	}
	return out, nil
}

// Post никогда не переходит по перенаправлениям и не возвращает наружу URL из ошибки HTTP.
func Post(ctx context.Context, t invite.Target, path string, body []byte, roots *x509.CertPool) ([]byte, error) {
	cfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
	if t.Pin != [32]byte{} {
		cfg.InsecureSkipVerify = true // В этом режиме доверие задаёт точный отпечаток DER.
		cfg.VerifyConnection = func(c tls.ConnectionState) error {
			if len(c.PeerCertificates) == 0 || sha256.Sum256(c.PeerCertificates[0].Raw) != t.Pin {
				return ErrAccess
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
		return nil, ErrAccess
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, ErrAccess
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if e != nil || len(b) > 65536 {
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
	if e != nil || len(r) < 38 || string(r[:4]) != "XSB2" || [32]byte(r[4:]) != target.Root || len(r) < 38+int(r[37]) {
		return nil, ErrAccess
	}
	label := string(r[38 : 38+int(r[37])])
	if len(label) > 64 || !utf8.ValidString(label) || strings.ContainsAny(label, "\r\n\x00") {
		return nil, ErrAccess
	}
	list := r[38+int(r[37]):]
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
	index := r[36] & 0x3f
	if e != nil || int(index) >= len(nodes) {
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
	if err := cfg.ValidateTLS(conf.RoleSpoke); err != nil {
		return nil, ErrAccess
	}
	if r[36]&0x80 != 0 {
		profile, err := conf.Render(cfg, sec)
		return []byte(profile), err
	}
	carrier, e := transport.NewClientWithCA(cfg.TLSName, cfg.TLSCAFile, cfg.TLSCA)
	if e != nil {
		return nil, ErrAccess
	}
	nc, e := carrier.DialTCP(ctx, &net.Dialer{Timeout: 5 * time.Second}, hub.Address.String())
	if e != nil {
		return nil, ErrAccess
	}
	defer nc.Close()
	stop := context.AfterFunc(ctx, func() { nc.Close() })
	defer stop()
	s, e := noise.Connect(nc, sec.Priv, hub.Key, "", cfg.Trust, noise.Channel{Mode: 1, Mask: provider.Link})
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
