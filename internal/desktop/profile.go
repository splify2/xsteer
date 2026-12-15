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
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
	xbootstrap "github.com/splify2/xsteer/bootstrap"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/invite"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/service"
	"github.com/splify2/xsteer/xlink"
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
	History         conf.ReceiveHistory `json:",omitzero"`
	live            *atomic.Pointer[Profile]
	Name            string
	Config          string // Содержит секрет. Только для DPAPI и канала к службе.
	Nodes           []Node
	Selected        int
	AutoNode        bool   `json:",omitempty"`
	PreferredKey    string `json:",omitempty"`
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

func (n Node) apply(c *conf.Conf) error {
	a, e := netip.ParseAddrPort(n.Endpoint)
	k, err := conf.KeyDecodeURL(n.Key)
	if c.Trust.Names != nil {
		if err != nil || c.Trust.Names[k] != n.Endpoint || n.Endpoint == "" {
			return errProfile
		}
		d, bad := xlink.Verify(c.SignedNodes, c.Trust, uint64(time.Now().Unix()))
		v, ok := d.Find(k)
		if bad != nil || !ok || v.Name != n.Endpoint {
			return errProfile
		}
		a, e = v.Addr, nil
		c.Peers[0].Name = v.Name
	}
	if e != nil || !a.Addr().Is4() || a.Port() == 0 || a.Addr().IsUnspecified() || a.Addr().IsMulticast() || err != nil || k == [32]byte{} {
		return errProfile
	}
	p := &c.Peers[0]
	if c.Provider && c.TLSMode != "legacy" && !(len(c.SignedNodes) > 4 && c.SignedNodes[3] >= '4') && (c.TLSName == "" || c.TLSName == p.Endpoint) {
		c.TLSName = a.Addr().String()
	}
	p.Pub = k
	p.Endpoint = a.Addr().String()
	p.EndpointPort = int(a.Port())
	return nil
}

// Open повторяет строгий разбор и на границе привилегированной службы.
func (p Profile) Open() (*conf.Conf, *conf.Secrets, error) {
	if p.Selected < 0 || p.Selected >= len(p.Nodes) || len(p.Nodes) > xlink.MaxNodes || len(p.Config) > conf.ConfMax || len(p.Name) > 253 || strings.ContainsAny(p.Name, "\r\n\x00") {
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
	c.History = p.History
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
		if c.Trust.Names == nil || other.Trust.Names == nil || !bytes.Equal(c.TLSCA, other.TLSCA) {
			return p, errProfile
		}
		// Части двух подписей объединять нельзя. Новый каталог обязан
		// подтверждать все сохранённые пары имени и ключа.
		d, err := xlink.Verify(other.SignedNodes, c.Trust, uint64(time.Now().Unix()))
		if err != nil {
			return p, errProfile
		}
		names := d.Names()
		for _, node := range p.Nodes {
			key, err := conf.KeyDecodeURL(node.Key)
			if err != nil || names[key] != node.Endpoint || node.Endpoint == "" {
				return p, errProfile
			}
		}
		old, err := xlink.Verify(c.SignedNodes, c.Trust, uint64(time.Now().Unix()))
		if err != nil || d.Serial < old.Serial || d.Serial == old.Serial && d.Serial != 0 && !bytes.Equal(other.SignedNodes, c.SignedNodes) {
			return p, errProfile
		}
		c.SignedNodes, c.Trust.Names = other.SignedNodes, names
		prior, working := old.WorkingNames(c.Trust.Root), d.WorkingNames(c.Trust.Root)
		if len(working) > 0 && (!slices.Contains(working, c.SNI) || len(prior) > 0 && prior[0] == c.SNI) {
			c.SNI, c.TLSName = working[0], working[0]
		}
		if err := p.Nodes[p.Selected].apply(c); err != nil {
			return p, err
		}
		next := p
		next.Nodes = make([]Node, 0, len(d.Nodes))
		for i, n := range d.Nodes {
			next.Nodes = append(next.Nodes, Node{n.Name, conf.KeyEncodeURL(n.Key)})
			if n.Key == c.Peers[0].Pub {
				next.Selected = i
			}
		}
		return next.save(c, s)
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
	if len(nodes) > xlink.MaxNodes {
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
	if len(raw) > invite.MaxLength || raw == "" {
		return p, errProfile
	}
	var c *conf.Conf
	var s *conf.Secrets
	var err error
	switch {
	case strings.HasPrefix(raw, invite.Prefix):
		body, e := xbootstrap.Import(ctx, raw, password, nil)
		if password != "" && errors.Is(e, invite.ErrLink) {
			return p, ErrPIN
		}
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
		if len(c.SignedNodes) > 0 {
			entries, e := xbootstrap.Verify(c.Trust.Root, c.SignedNodes, uint64(time.Now().Unix()))
			if e != nil {
				s.Wipe()
				return p, errProfile
			}
			p.Selected = -1
			for i, n := range entries {
				ep := n.Name
				if ep == "" {
					ep = n.Address.String()
				}
				p.Nodes = append(p.Nodes, Node{ep, conf.KeyEncodeURL(n.Key)})
				if n.Key == c.Peers[0].Pub && n.Address.Addr().String() == c.Peers[0].Endpoint && int(n.Address.Port()) == c.Peers[0].EndpointPort {
					p.Selected = i
				}
			}
			if p.Selected < 0 {
				s.Wipe()
				return Profile{}, errProfile
			}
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
		if e != nil || pin == [32]byte{} || len(network.Nodes) == 0 || len(network.Nodes) > xlink.MaxNodes {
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
	peer := c.Peers[0]
	if c.Provider && c.TLSMode != "legacy" && c.TLSName == "" {
		c.TLSName = peer.Endpoint
	}
	if len(p.Nodes) == 0 && peer.Name != "" {
		d, err := xlink.Verify(c.SignedNodes, c.Trust, uint64(time.Now().Unix()))
		if err != nil {
			return Profile{}, errProfile
		}
		for i, n := range d.Nodes {
			if n.Key == peer.Pub {
				p.Selected = i
			}
			p.Nodes = append(p.Nodes, Node{n.Name, conf.KeyEncodeURL(n.Key)})
		}
	}
	if len(p.Nodes) == 0 {
		p.Nodes = []Node{{fmt.Sprintf("%s:%d", peer.Endpoint, peer.EndpointPort), conf.KeyEncodeURL(peer.Pub)}}
	}
	if p.Name == "" {
		p.Name = p.Nodes[0].Endpoint
	}
	if len(p.Name) > 253 || strings.ContainsAny(p.Name, "\r\n\x00") {
		return Profile{}, errProfile
	}
	p.AutoNode, p.PreferredKey = true, p.Nodes[p.Selected].Key
	if !p.AwaitingAddress || strings.HasPrefix(raw, invite.Prefix) {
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
		if len(b) > invite.MaxLength {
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

func (p Profile) SetSNI(name string) (Profile, error) {
	c, s, err := p.Open()
	if err != nil {
		return p, err
	}
	defer s.Wipe()
	d, err := xlink.Verify(c.SignedNodes, c.Trust, uint64(time.Now().Unix()))
	if err != nil || !slices.Contains(d.WorkingNames(c.Trust.Root), name) {
		return p, errProfile
	}
	c.TLSName, c.SNI = name, name
	return p.save(c, s)
}

func (p Profile) UpdateCredentials(u conf.Credentials) (Profile, error) {
	c, s, e := p.Open()
	if e != nil {
		return p, e
	}
	defer s.Wipe()
	if p.AutoNode {
		c = c.RoutingBase(u.Nodes, c.Trust)
	}
	c, e = c.WithCredentials(u, s.Priv)
	if e != nil {
		return p, e
	}
	d, e := xlink.Verify(c.SignedNodes, c.Trust, uint64(time.Now().Unix()))
	if e != nil {
		return p, e
	}
	p.Nodes = nil
	for i, n := range d.Nodes {
		p.Nodes = append(p.Nodes, Node{n.Name, conf.KeyEncodeURL(n.Key)})
		if n.Key == c.Peers[0].Pub {
			p.Selected = i
		}
	}
	return p.save(c, s)
}
