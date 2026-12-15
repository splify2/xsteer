package desktop

import (
	"net/netip"

	"github.com/splify2/xsteer/internal/appvpn"
)

// Правила одного подуровня WFP. Больший вес рассматривается первым.
type rule struct {
	Priority                uint64
	Allow, V6, Loop, Tunnel bool
	App                     string
	Remote                  netip.Prefix
	Port, LocalPort         uint16
	Protocol                uint8
}

func firewallPlan(p Policy, ep netip.AddrPort, exe string, xdns bool, dns, routes []string) []rule {
	v4loop := netip.MustParsePrefix("127.0.0.1/32")
	plan := []rule{
		{Priority: 100, Allow: true, App: exe, Remote: netip.PrefixFrom(ep.Addr(), 32), Port: ep.Port()},
	}
	if !p.AllowIPv6 || p.Kill || !p.Full {
		plan = append(plan, rule{Priority: 90, V6: true, Loop: true, Allow: true}, rule{Priority: 10, V6: true})
	}
	if len(p.Apps) > 0 {
		for _, app := range p.Apps {
			plan = append(plan, rule{Priority: 99, Allow: true, App: app, Remote: v4loop, Port: ProxyPort, Protocol: 6}, rule{Priority: 40, App: app})
		}
		plan = append(plan, rule{Priority: 98, Remote: v4loop, Port: ProxyPort, Protocol: 6})
	}
	if xdns || len(dns) > 0 {
		if xdns {
			plan = append(plan, rule{Priority: 96, Allow: true, Remote: v4loop, Port: 53})
		} else {
			for _, s := range dns {
				ip, e := netip.ParseAddr(s)
				if e == nil && ip.Is4() {
					plan = append(plan, rule{Priority: 96, Allow: true, Tunnel: true, Remote: netip.PrefixFrom(ip, 32), Port: 53})
				}
			}
		}
		for _, port := range []uint16{53, 853, 5353, 5355, 137} {
			plan = append(plan, rule{Priority: 95, Port: port})
		}
	}
	plan = append(plan, rule{Priority: 90, Loop: true, Allow: true}, rule{Priority: 80, Tunnel: true, Allow: true}, rule{Priority: 75, App: exe})
	if p.Kill {
		plan = append(plan, rule{Priority: 35, Allow: true, Protocol: 17, LocalPort: 68, Port: 67})
		for _, s := range routes {
			n, _ := netip.ParsePrefix(s)
			if n.Bits() == 0 {
				n = netip.Prefix{}
			}
			plan = append(plan, rule{Priority: 10, Remote: n})
		}
	}
	return plan
}

// Разрешение TCP и UDP при поднятом туннеле необходимо на ALE_AUTH_CONNECT.
// Запрет здесь сработал бы ещё до появления пакета на слое NETWORK.
func appFirewall(mode appvpn.Mode, paths []string, ep netip.AddrPort, exe, systemHost string, up bool) []rule {
	plan := []rule{
		{Priority: 100, Allow: true, App: exe, Remote: netip.PrefixFrom(ep.Addr(), 32), Port: ep.Port()},
		{Priority: 99, Allow: true, Loop: true},
		{Priority: 99, Allow: true, Loop: true, V6: true},
		{Priority: 98, App: exe},
		{Priority: 97, Allow: true, App: systemHost, Protocol: 17, LocalPort: 68, Port: 67},
	}
	// DNS Client обслуживает и прямые приложения. Правила отдельных
	// процессов применяются только к принадлежащим им сокетам.
	if mode == appvpn.Except {
		for _, proto := range []byte{6, 17} {
			plan = append(plan, rule{Priority: 96, App: systemHost, Port: 53, Protocol: proto, Allow: true}, rule{Priority: 96, App: systemHost, Port: 53, Protocol: proto, V6: true, Allow: true})
		}
	}
	protect := func(app string) {
		plan = append(plan, rule{Priority: 30, App: app}, rule{Priority: 30, App: app, V6: true})
		if up {
			plan = append(plan, rule{Priority: 40, Allow: true, App: app, Protocol: 6}, rule{Priority: 40, Allow: true, App: app, Protocol: 17})
		}
	}
	if mode == appvpn.Except {
		for _, path := range paths {
			plan = append(plan, rule{Priority: 60, Allow: true, App: path}, rule{Priority: 60, Allow: true, App: path, V6: true})
		}
		protect("")
	} else {
		for _, path := range paths {
			protect(path)
		}
	}
	return plan
}

// Разрешение на Wintun по LUID действительно только при живом адаптере.
func crashPlan(plan []rule, kill bool) []rule {
	var out []rule
	if kill {
		for _, r := range plan {
			if !r.Tunnel {
				out = append(out, r)
			}
		}
	}
	return out
}

// Один список для WFP, сокетов службы и клиента. Разрешение только
// процессу службы и только на подписанные пары IP:порт данного запуска.
type endpoints map[netip.AddrPort]bool

func (e endpoints) permits(addr netip.AddrPort) bool { return e[addr] }

func (e endpoints) extend(plan []rule, primary netip.AddrPort, exe string) []rule {
	for addr := range e {
		if addr != primary {
			plan = append(plan, rule{Priority: 100, Allow: true, App: exe, Remote: netip.PrefixFrom(addr.Addr(), 32), Port: addr.Port()})
		}
	}
	return plan
}
