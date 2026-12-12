package desktop

import (
	"net/netip"

	"github.com/splify2/xsteer/internal/appvpn"
)

// Правила одного подуровня WFP. Больший вес рассматривается первым.
type rule struct {
	priority                uint64
	allow, v6, loop, tunnel bool
	app                     string
	remote                  netip.Prefix
	port, localPort         uint16
	protocol                uint8
}

func firewallPlan(p Policy, ep netip.AddrPort, exe string, xdns bool, dns, routes []string) []rule {
	v4loop := netip.MustParsePrefix("127.0.0.1/32")
	plan := []rule{
		{priority: 100, allow: true, app: exe, remote: netip.PrefixFrom(ep.Addr(), 32), port: ep.Port()},
		{priority: 90, v6: true, loop: true, allow: true},
		{priority: 10, v6: true},
	}
	if len(p.Apps) > 0 {
		for _, app := range p.Apps {
			plan = append(plan, rule{priority: 99, allow: true, app: app, remote: v4loop, port: ProxyPort, protocol: 6}, rule{priority: 40, app: app})
		}
		plan = append(plan, rule{priority: 98, remote: v4loop, port: ProxyPort, protocol: 6})
	}
	if xdns || len(dns) > 0 {
		if xdns {
			plan = append(plan, rule{priority: 96, allow: true, remote: v4loop, port: 53})
		} else {
			for _, s := range dns {
				ip, e := netip.ParseAddr(s)
				if e == nil && ip.Is4() {
					plan = append(plan, rule{priority: 96, allow: true, tunnel: true, remote: netip.PrefixFrom(ip, 32), port: 53})
				}
			}
		}
		for _, port := range []uint16{53, 853, 5353, 5355, 137} {
			plan = append(plan, rule{priority: 95, port: port})
		}
	}
	plan = append(plan, rule{priority: 90, loop: true, allow: true}, rule{priority: 80, tunnel: true, allow: true}, rule{priority: 75, app: exe})
	if p.Kill {
		plan = append(plan, rule{priority: 35, allow: true, protocol: 17, localPort: 68, port: 67})
		for _, s := range routes {
			n, _ := netip.ParsePrefix(s)
			if n.Bits() == 0 {
				n = netip.Prefix{}
			}
			plan = append(plan, rule{priority: 10, remote: n})
		}
	}
	return plan
}

// Разрешение TCP и UDP при поднятом туннеле необходимо на ALE_AUTH_CONNECT.
// Запрет здесь сработал бы ещё до появления пакета на слое NETWORK.
func appFirewall(mode appvpn.Mode, paths []string, ep netip.AddrPort, exe, systemHost string, up bool) []rule {
	plan := []rule{
		{priority: 100, allow: true, app: exe, remote: netip.PrefixFrom(ep.Addr(), 32), port: ep.Port()},
		{priority: 99, allow: true, loop: true},
		{priority: 99, allow: true, loop: true, v6: true},
		{priority: 98, app: exe},
		{priority: 97, allow: true, app: systemHost, protocol: 17, localPort: 68, port: 67},
	}
	// DNS Client обслуживает и прямые приложения. Правила отдельных
	// процессов применяются только к принадлежащим им сокетам.
	if mode == appvpn.Except {
		for _, proto := range []byte{6, 17} {
			plan = append(plan, rule{priority: 96, app: systemHost, port: 53, protocol: proto, allow: true}, rule{priority: 96, app: systemHost, port: 53, protocol: proto, v6: true, allow: true})
		}
	}
	protect := func(app string) {
		plan = append(plan, rule{priority: 30, app: app}, rule{priority: 30, app: app, v6: true})
		if up {
			plan = append(plan, rule{priority: 40, allow: true, app: app, protocol: 6}, rule{priority: 40, allow: true, app: app, protocol: 17})
		}
	}
	if mode == appvpn.Except {
		for _, path := range paths {
			plan = append(plan, rule{priority: 60, allow: true, app: path}, rule{priority: 60, allow: true, app: path, v6: true})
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
			if !r.tunnel {
				out = append(out, r)
			}
		}
	}
	return out
}
