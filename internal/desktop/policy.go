package desktop

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/internal/appvpn"
)

type Policy struct {
	AllowIPv6  bool `json:",omitempty"` // старые профили по умолчанию блокируют IPv6
	BlockDoH   bool `json:",omitempty"`
	Full, Kill bool
	Routes     string
	Apps       []string
	// Пустой режим сохраняет прежний смысл Apps (SOCKS).
	Mode     appvpn.Mode `json:",omitempty"`
	Children bool        `json:",omitempty"`
}

func DefaultPolicy(c *conf.Conf) Policy {
	var p Policy
	var routes []string
	for _, a := range c.Peers[0].Allowed {
		if a.Plen == 0 {
			p.Full = true
			continue
		}
		routes = append(routes, fmt.Sprintf("%s/%d", ip(a.Net), a.Plen))
	}
	p.Routes = strings.Join(routes, ", ")
	p.Kill = p.Full
	return p
}

func (p Policy) Prefixes() ([]string, error) {
	if p.Mode != "" && p.Mode != appvpn.Only && p.Mode != appvpn.Except {
		return nil, errors.New("неизвестный режим туннеля")
	}
	if len(p.Apps) > 16 {
		return nil, errors.New("допустимо до 16 приложений")
	}
	if p.Full && (len(p.Apps) > 0 || p.Mode != "") || p.Children && p.Mode == "" {
		return nil, errors.New("проверьте режим туннеля и список приложений")
	}
	for _, path := range p.Apps {
		if !appvpn.ValidEXE(path, p.Mode != "") {
			if p.Mode != "" {
				return nil, errors.New("укажите локальный путь или имя с расширением .exe")
			}
			return nil, errors.New("для SOCKS нужен локальный путь к EXE")
		}
	}
	if p.Mode != "" {
		if len(p.Apps) == 0 {
			return nil, errors.New("добавьте хотя бы одно приложение")
		}
		if strings.TrimSpace(p.Routes) != "" {
			return nil, errors.New("подсети и прозрачный режим несовместимы")
		}
		return nil, nil
	}
	if p.Full {
		return []string{"0.0.0.0/0"}, nil
	}
	if strings.TrimSpace(p.Routes) == "" && len(p.Apps) > 0 {
		return nil, nil
	}
	var out []string
	for _, s := range strings.Split(p.Routes, ",") {
		n, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil || !n.Addr().Is4() || n.Bits() == 0 || len(out) >= conf.AllowedMax {
			return nil, errors.New("укажите подсети IPv4 через запятую или выберите полный туннель")
		}
		out = append(out, n.Masked().String())
	}
	return out, nil
}
