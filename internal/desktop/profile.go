// Package desktop объединяет клиентский путь окна, службы и стенда без GUI.
package desktop

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
	xbootstrap "github.com/splify2/xsteer/bootstrap"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/invite"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/service"
)

type Node struct {
	Endpoint string `json:"endpoint"`
	Key      string `json:"pk"`
}

type Network struct {
	Root  string `json:"root"`
	Nodes []Node `json:"nodes"`
}

type Profile struct {
	Name            string
	Config          string // Содержит секрет. Только для DPAPI и канала к службе.
	Nodes           []Node
	Selected        int
	Policy          Policy
	AwaitingAddress bool
}

var errProfile = errors.New("проверьте ссылку, ключи и адрес ноды")
var errBootstrap = errors.New("не удалось получить профиль по HTTPS, проверьте адрес и токен")

func ip(n uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], n)
	return netip.AddrFrom4(b)
}
func Public(s *conf.Secrets) [32]byte {
	priv, _ := ecdh.X25519().NewPrivateKey(s.Priv[:])
	return [32]byte(priv.PublicKey().Bytes())
}

func entryEndpoint(n xbootstrap.Entry) string {
	if n.Name != "" {
		return fmt.Sprintf("%s:%d", n.Name, n.Address.Port())
	}
	return n.Address.String()
}
func (n Node) apply(c *conf.Conf) error {
	endpoint := n.Endpoint
	if c.Trust.Names != nil {
		entries, e := xbootstrap.Verify(c.Trust.Root, c.SignedNodes, uint64(time.Now().Unix()))
		if e != nil {
			return errProfile
		}
		endpoint = ""
		for _, v := range entries {
			if entryEndpoint(v) == n.Endpoint && conf.KeyEncodeURL(v.Key) == n.Key {
				endpoint = v.Address.String()
				break
			}
		}
	}
	a, e := netip.ParseAddrPort(endpoint)
	k, err := conf.KeyDecodeURL(n.Key)
	if e != nil || !a.Addr().Is4() || a.Port() == 0 || a.Addr().IsUnspecified() || a.Addr().IsMulticast() || err != nil || k == [32]byte{} {
		return errProfile
	}
	p := &c.Peers[0]
	if c.Provider && c.TLSMode != "legacy" && (c.TLSName == "" || c.TLSName == p.Endpoint) {
		c.TLSName = a.Addr().String()
	}
	p.Pub = k
	p.Endpoint = a.Addr().String()
	p.EndpointPort = int(a.Port())
	return nil
}

// Open повторяет строгий разбор и на границе привилегированной службы.
func (p Profile) Open() (*conf.Conf, *conf.Secrets, error) {
	if p.Selected < 0 || p.Selected >= len(p.Nodes) || len(p.Nodes) > 256 || len(p.Config) > conf.ConfMax || len(p.Name) > 260 || strings.ContainsAny(p.Name, "\r\n\x00") {
		return nil, nil, errProfile
	}
	c, s, e := conf.Parse([]byte(p.Config), conf.RoleSpoke)
	if e != nil {
		return nil, nil, errProfile
	}
	if p.Nodes[p.Selected].apply(c) != nil || s.Priv == [32]byte{} {
		s.Wipe()
		return nil, nil, errProfile
	}
	return c, s, nil
}

func (p Profile) save(c *conf.Conf, s *conf.Secrets) (Profile, error) {
	raw, e := conf.Render(c, s)
	if e != nil || len(raw) > conf.ConfMax {
		return p, errProfile
	}
	p.Config = raw
	return p, nil
}

func (p Profile) SetTransport(mode string) (Profile, error) {
	c, s, e := p.Open()
	if e != nil {
		return p, e
	}
	defer s.Wipe()
	if mode != "tcp" && mode != "auto" && mode != "quic" || !c.Provider && mode != "tcp" {
		return p, errors.New("для xs:// доступен только TCP")
	}
	if c.Provider {
		c.Transport = mode
	}
	return p.save(c, s)
}

// AddNodes переносит только публичные адреса и ключи из нового приглашения.
// Устройство сохраняет свой ключ, цепочку и локальные запреты.
func (p Profile) AddNodes(invite Profile) (Profile, error) {
	c, s, e := p.Open()
	if e != nil {
		return p, e
	}
	defer s.Wipe()
	other, sec, e := invite.Open()
	if e != nil {
		return p, e
	}
	defer sec.Wipe()
	if !c.Provider || !other.Provider || other.Trust.Root != c.Trust.Root {
		return p, errors.New("у профилей разные провайдеры")
	}
	if c.Trust.Names != nil || other.Trust.Names != nil {
		if other.Trust.Names == nil || c.Trust.Names == nil || binary.BigEndian.Uint64(other.SignedNodes[4:]) < binary.BigEndian.Uint64(c.SignedNodes[4:]) {
			return p, errProfile
		}
		known := make(map[string][32]byte, len(c.Trust.Names))
		for key, name := range c.Trust.Names {
			known[name] = key
		}
		for key, name := range other.Trust.Names {
			if old, ok := known[name]; ok && old != key {
				return p, errors.New("у знакомой ноды изменился ключ, сверьте его у провайдера")
			}
		}
		selected := -1
		for i, n := range invite.Nodes {
			if n.Key == p.Nodes[p.Selected].Key && other.Trust.Names[c.Peers[0].Pub] == c.Trust.Names[c.Peers[0].Pub] {
				selected = i
			}
		}
		if selected < 0 {
			return p, errProfile
		}
		c.SignedNodes = other.SignedNodes
		c.Trust.Names = other.Trust.Names
		c.Trust.NamesUntil = other.Trust.NamesUntil
		p.Nodes = invite.Nodes
		p.Selected = selected
		if p.Nodes[selected].apply(c) != nil {
			return p, errProfile
		}
		return p.save(c, s)
	}
	var nodes []Node
	known := make(map[string][32]byte)
	for _, list := range [][]Node{p.Nodes, invite.Nodes} {
		for _, node := range list {
			if e := node.apply(other); e != nil {
				return p, e
			}
			k := other.Peers[0].Pub
			if prev, ok := known[node.Endpoint]; ok {
				if prev != k {
					return p, errors.New("у знакомой ноды изменился ключ, сверьте его у провайдера")
				}
				continue
			}
			known[node.Endpoint] = k
			nodes = append(nodes, node)
		}
	}
	if len(nodes) > 256 {
		return p, errors.New("в профиле может быть до 256 нод")
	}
	p.Nodes = nodes
	return p, nil
}

// Import не передаёт исходный текст разборщика в ошибки и журнал.
// Для токена предусмотрен отдельный заменяемый обмен вне xlink.
func Import(ctx context.Context, raw, root string, httpClient *http.Client) (Profile, error) {
	return ImportWithPIN(ctx, raw, root, "", httpClient)
}

// ImportWithPIN читает приглашение и перенос устройства. Пароль остаётся у клиента.
func ImportWithPIN(ctx context.Context, raw, root, password string, httpClient *http.Client) (Profile, error) {
	var p Profile
	raw = strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	root = strings.TrimSpace(root)
	if len(raw) > conf.ConfMax || raw == "" {
		return p, errProfile
	}
	var c *conf.Conf
	var s *conf.Secrets
	var err error
	switch {
	case strings.HasPrefix(raw, invite.Prefix):
		body, e := xbootstrap.Import(ctx, raw, password, nil)
		if e != nil && !errors.Is(e, service.Pending) {
			return p, e
		}
		defer clear(body)
		p.AwaitingAddress = errors.Is(e, service.Pending)
		c, s, err = conf.Parse(body, conf.RoleSpoke)
		if err != nil {
			return p, errProfile
		}
		p.Name = c.TokenLabel
		if p.Name == "" {
			p.Name = "Устройство xsteer"
		}
	case strings.HasPrefix(raw, "xsboot://"):
		var network Network
		network, err = bootstrap(ctx, raw, httpClient)
		if err != nil {
			return p, err
		}
		if network.Root == "" {
			network.Root = root
		}
		pin, e := conf.KeyDecodeURL(network.Root)
		if e != nil || pin == [32]byte{} || len(network.Nodes) == 0 || len(network.Nodes) > 256 {
			return p, errProfile
		}
		p.Nodes = network.Nodes
		// Парсер профилей требует IPv4 и AllowedIPs. До ответа xlink
		// технический адрес запрещено применять к интерфейсу.
		p.AwaitingAddress = true
		c = &conf.Conf{Provider: true, Trust: provider.Trust{Root: pin}, Transport: "auto", Addr: 0x0a000002, AddrPlen: 32, Peers: []conf.Peer{{Allowed: []conf.Allowed{{Net: 0x0a000002, Plen: 32}}, Keepalive: 25}}}
		seen := map[string]bool{}
		for _, node := range p.Nodes {
			if node.apply(c) != nil || seen[node.Endpoint] {
				return p, errProfile
			}
			seen[node.Endpoint] = true
		}
		_ = p.Nodes[0].apply(c)
		s = &conf.Secrets{HasPriv: true}
		rand.Read(s.Priv[:])
	case conf.IsLink(raw):
		c, s, p.Name, err = conf.ParseLink(raw, conf.RoleSpoke)
	default:
		c, s, err = conf.Parse([]byte(raw), conf.RoleSpoke)
	}
	if err != nil {
		return p, errProfile
	}
	defer s.Wipe()
	if root != "" {
		pin, e := conf.KeyDecodeURL(root)
		if e != nil || pin == [32]byte{} || c.Provider && c.Trust.Root != pin {
			return p, errors.New("корень провайдера не совпал")
		}
		c.Provider = true
		c.Trust.Root = pin
	}
	if s.Priv == [32]byte{} {
		return p, errProfile
	}
	if len(c.Trust.Chain) > 0 {
		if _, err = c.Trust.Local(s.Priv, false, provider.Tun, uint64(time.Now().Unix())); err != nil {
			return p, err
		}
	}
	if len(c.SignedNodes) > 0 {
		entries, e := xbootstrap.Verify(c.Trust.Root, c.SignedNodes, uint64(time.Now().Unix()))
		if e != nil {
			return p, errProfile
		}
		p.Selected = -1
		for i, n := range entries {
			p.Nodes = append(p.Nodes, Node{entryEndpoint(n), conf.KeyEncodeURL(n.Key)})
			if n.Key == c.Peers[0].Pub && n.Address.Addr().String() == c.Peers[0].Endpoint && int(n.Address.Port()) == c.Peers[0].EndpointPort {
				p.Selected = i
			}
		}
		if p.Selected < 0 {
			return Profile{}, errProfile
		}
	}
	peer := c.Peers[0]
	if c.Provider && c.TLSMode != "legacy" && c.TLSName == "" {
		c.TLSName = peer.Endpoint
	}
	if len(p.Nodes) == 0 {
		p.Nodes = []Node{{fmt.Sprintf("%s:%d", peer.Endpoint, peer.EndpointPort), conf.KeyEncodeURL(peer.Pub)}}
	}
	if p.Name == "" {
		p.Name = p.Nodes[0].Endpoint
	}
	if len(p.Name) > 260 || strings.ContainsAny(p.Name, "\r\n\x00") {
		return Profile{}, errProfile
	}
	if !p.AwaitingAddress {
		p.Policy = DefaultPolicy(c)
	}
	return p.save(c, s)
}

func bootstrap(ctx context.Context, raw string, h *http.Client) (Network, error) {
	var out Network
	u, e := url.Parse(raw)
	if e != nil || u.User != nil || u.Path != "" || u.Fragment != "" || u.Opaque != "" {
		return out, errProfile
	}
	a, e := netip.ParseAddrPort(u.Host)
	if e != nil || !a.Addr().Is4() || a.Port() == 0 {
		return out, errProfile
	}
	q, e := url.ParseQuery(u.RawQuery)
	if e != nil {
		return out, errProfile
	}
	for k, v := range q {
		if len(v) != 1 || v[0] == "" || k != "token" && k != "pk" && k != "root" {
			return out, errProfile
		}
	}
	if q.Get("token") == "" {
		return Network{q.Get("root"), []Node{{u.Host, q.Get("pk")}}}, nil
	}
	token := q.Get("token")
	if len(q) != 1 || len(token) > 2048 || strings.ContainsAny(token, " \r\n\t") {
		return out, errProfile
	}
	req, e := http.NewRequestWithContext(ctx, "POST", "https://"+u.Host+"/.well-known/xsteer/bootstrap", nil)
	if e != nil {
		return out, errProfile
	}
	req.Header.Set("Authorization", "Bearer "+token)
	cl := http.Client{Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if h != nil {
		cl.Transport = h.Transport
	}
	resp, e := cl.Do(req)
	if e != nil {
		return out, errBootstrap
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(io.LimitReader(resp.Body, conf.ConfMax+1))
	if resp.StatusCode != 200 || e != nil || len(b) > conf.ConfMax || json.Unmarshal(b, &out) != nil || out.Root == "" {
		return Network{}, errBootstrap
	}
	return out, nil
}

// ReadImport ограничивает и размер файла, и распакованные пиксели QR.
func ReadImport(r io.Reader) (string, error) {
	b, e := io.ReadAll(io.LimitReader(r, 8<<20+1))
	if e != nil || len(b) > 8<<20 {
		return "", errProfile
	}
	cfg, _, e := image.DecodeConfig(bytes.NewReader(b))
	if e != nil {
		if len(b) > conf.ConfMax {
			return "", errProfile
		}
		return string(b), nil
	}
	if cfg.Width > 4096 || cfg.Height > 4096 || cfg.Width*cfg.Height > 8<<20 {
		return "", errProfile
	}
	img, _, e := image.Decode(bytes.NewReader(b))
	if e != nil {
		return "", errProfile
	}
	bitmap, e := gozxing.NewBinaryBitmapFromImage(img)
	if e != nil {
		return "", errProfile
	}
	reader := qrcode.NewQRCodeReader()
	code, e := reader.Decode(bitmap, nil)
	if e != nil {
		// У плотного QR из файла известны ориентация и белые поля.
		code, e = reader.Decode(bitmap, map[gozxing.DecodeHintType]interface{}{gozxing.DecodeHintType_PURE_BARCODE: true})
	}
	if e != nil {
		return "", errors.New("не удалось прочитать QR-код")
	}
	return code.GetText(), nil
}
