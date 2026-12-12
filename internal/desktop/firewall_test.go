package desktop

import (
	"net/netip"
	"testing"

	"github.com/splify2/xsteer/internal/appvpn"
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

func TestЗащитаПриложенийWFP(t *testing.T) {
	ep := netip.MustParseAddrPort("192.0.2.3:443")
	for _, except := range []bool{false, true} {
		mode := appvpn.Only
		protected, direct := "браузер", "другое"
		if except {
			mode = appvpn.Except
			protected, direct = direct, protected
		}
		for _, up := range []bool{false, true} {
			plan := appFirewall(mode, []string{"браузер"}, ep, "служба", "DNS", up)
			allows := func(app string, v6 bool, port uint16, proto uint8) bool {
				best := rule{allow: true}
				for _, r := range plan {
					if r.priority > best.priority && !r.loop && r.localPort == 0 && (r.app == "" || r.app == app) && r.v6 == v6 && (r.port == 0 || r.port == port) && (r.protocol == 0 || r.protocol == proto) {
						best = r
					}
				}
				return best.allow
			}
			for _, proto := range []byte{6, 17} {
				if !allows("служба", false, 443, proto) || allows("служба", false, 80, proto) || !allows(direct, false, 443, proto) || !allows(direct, true, 80, proto) || allows(protected, false, 443, proto) != up || allows(protected, true, 443, proto) || !allows("DNS", false, 53, proto) || !allows(direct, false, 53, proto) {
					t.Fatal("нарушена изоляция", mode, up, proto)
				}
			}
			if allows(protected, false, 0, 1) {
				t.Fatal("неподдерживаемый протокол")
			}
		}
	}
}

func TestCrashPlan(t *testing.T) {
	ep := netip.MustParseAddrPort("192.0.2.3:443")
	full := firewallPlan(Policy{Full: true, Kill: true}, ep, "service", true, nil, []string{"0.0.0.0/0"})
	if len(crashPlan(full, false)) != 0 {
		t.Fatal("kill выключен")
	}
	for _, r := range crashPlan(full, true) {
		if r.tunnel {
			t.Fatal("постоянный LUID")
		}
	}
	for _, r := range appFirewall(appvpn.Only, []string{"selected"}, ep, "service", "system", false) {
		if !r.allow && r.app != "selected" && r.app != "service" {
			t.Fatal("заблокированы прямые приложения")
		}
		if r.app == "selected" && r.allow {
			t.Fatal("разрешение пережило аварию")
		}
	}
}
