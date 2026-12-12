package desktop

import (
	"net/netip"
	"testing"
)

func TestПравилаWFP(t *testing.T) {
	ep := netip.MustParseAddrPort("192.0.2.3:443")
	for _, full := range []bool{false, true} {
		p := Policy{Kill: true, Full: full, Routes: "10.0.0.0/8"}
		if !full {
			p.Apps = []string{"C:\\Apps\\a.exe"}
		}
		routes, e := p.Prefixes()
		if e != nil {
			t.Fatal(e)
		}
		plan := firewallPlan(p, ep, "служба", true, nil, routes)
		allow := func(ip, app string, port uint16, tun bool) bool {
			addr := netip.MustParseAddr(ip)
			best := rule{allow: true}
			for _, r := range plan {
				if r.priority <= best.priority || r.v6 != addr.Is6() || r.app != "" && r.app != app || r.loop && !addr.IsLoopback() || r.remote.IsValid() && !r.remote.Contains(addr) || r.port != 0 && r.port != port || r.tunnel && !tun || r.protocol != 0 && r.protocol != 6 {
					continue
				}
				best = r
			}
			return best.allow
		}
		if !allow("192.0.2.3", "служба", 443, false) || allow("10.0.1.1", "браузер", 80, false) || allow("2001:db8::1", "браузер", 80, false) || !allow("10.0.1.1", "браузер", 80, true) {
			t.Fatal("маршрутизация")
		}
		if allow("8.8.8.8", "браузер", 53, false) || allow("8.8.8.8", "браузер", 853, true) || !allow("127.0.0.1", "DNS", 53, false) {
			t.Fatal("правила DNS")
		}
		if full && allow("192.0.2.3", "браузер", 443, false) {
			t.Fatal("исключение распространяется на чужой процесс")
		}
		if !full && (!allow("127.0.0.1", p.Apps[0], ProxyPort, false) || allow("127.0.0.1", "браузер", ProxyPort, false) || allow("192.0.2.4", p.Apps[0], 443, false) || !allow("192.0.2.4", "браузер", 443, false)) {
			t.Fatal("изоляция приложений")
		}
	}
}
