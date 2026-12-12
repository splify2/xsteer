package desktop

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/splify2/xsteer/conf"
)

type Policy struct {
	Full, Kill bool
	Routes     string
	Apps       []string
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
	if len(p.Apps) > 16 || p.Full && len(p.Apps) > 0 {
		return nil, errors.New("выберите полный туннель или приложения")
	}
	for _, path := range p.Apps {
		if len(path) < 8 || len(path) > 512 || !(path[0] >= 'A' && path[0] <= 'Z' || path[0] >= 'a' && path[0] <= 'z') || path[1:3] != ":\\" || !strings.HasSuffix(strings.ToLower(path), ".exe") || strings.ContainsAny(path[2:], ":\x00\n\r/") || strings.Contains(path, "..") {
			return nil, errors.New("нужен локальный путь к EXE")
		}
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
