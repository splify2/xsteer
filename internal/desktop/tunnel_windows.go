package desktop

import (
	"context"
	"errors"
	"fmt"
	"math/bits"
	"net/netip"
	"os"
	"syscall"

	"github.com/splify2/xsteer/tun"
	"github.com/splify2/xsteer/wire"
	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// Разрешения живут только до завершения службы. В том же подслое
// запреты с меньшим весом продолжают действовать после закрытия сессии.
func install(s *wf.Session, luid uint64, rules []rule, persistent []string) error {
	for i, r := range rules {
		var id windows.GUID
		var e error
		if persistent == nil {
			id, e = windows.GenerateGUID()
		} else {
			id, e = windows.GUIDFromString(persistent[i])
		}
		if e != nil {
			return e
		}
		filter := &wf.Rule{ID: wf.RuleID(id), Provider: guardProvider, Sublayer: guardLayer, Persistent: persistent != nil, Name: "xsteer", Weight: r.Priority, Layer: wf.LayerALEAuthConnectV4, Action: wf.ActionBlock}
		if r.V6 {
			filter.Layer = wf.LayerALEAuthConnectV6
		}
		if r.Allow {
			filter.Action = wf.ActionPermit
		}
		add := func(f wf.FieldID, v any) {
			filter.Conditions = append(filter.Conditions, &wf.Match{Field: f, Op: wf.MatchTypeEqual, Value: v})
		}
		if r.App != "" {
			if len(r.App) < 3 {
				return errors.New("неверный путь WFP")
			}
			root, e := windows.UTF16PtrFromString(r.App[:3])
			if e != nil || windows.GetDriveType(root) != windows.DRIVE_FIXED {
				return errors.New("приложение должно быть на локальном диске")
			}
			app, e := wf.AppID(r.App)
			if e != nil {
				return e
			}
			add(wf.FieldALEAppID, app)
		}
		if r.Loop {
			filter.Conditions = append(filter.Conditions, &wf.Match{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsAllSet, Value: wf.ConditionFlagIsLoopback})
		}
		if r.Remote.IsValid() {
			add(wf.FieldIPRemoteAddress, r.Remote)
		}
		if r.Tunnel {
			add(wf.FieldIPLocalInterface, luid)
		}
		if r.Protocol != 0 {
			add(wf.FieldIPProtocol, r.Protocol)
		}
		if r.Port != 0 {
			add(wf.FieldIPRemotePort, r.Port)
		}
		if r.LocalPort != 0 {
			add(wf.FieldIPLocalPort, r.LocalPort)
		}
		if e = s.AddRule(filter); e != nil {
			return fmt.Errorf("фильтр %d — %w", r.Priority, e)
		}
	}
	return nil
}

// Сокеты xdns и xtun выбирают физическую карту при каждом переподключении.
func physical(network, address string, raw syscall.RawConn) error {
	control, _, e := tun.DialControl("xsteer")
	if e != nil {
		return e
	}
	return control(network, address, raw)
}

func RunTunnel(ctx context.Context, p Profile, c *Controller) (result error) {
	defer func() {
		if ctx.Err() != nil {
			if err := ReleaseProtection(); err != nil {
				result = fmt.Errorf("снятие защиты WFP — %w", err)
			}
		}
	}()
	cfg, sec, e := p.TunnelConfig()
	if e != nil {
		return e
	}
	defer sec.Wipe()
	const name = "xsteer"
	dev, e := tun.Open(name)
	if e != nil {
		return fmt.Errorf("адаптер Wintun — %w", e)
	}
	defer dev.Close()
	luid, e := tun.InterfaceLUID(name)
	if e != nil {
		return e
	}
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	ep, e := netip.ParseAddrPort(fmt.Sprintf("%s:%d", cfg.Peers[0].Endpoint, cfg.Peers[0].EndpointPort))
	if e != nil {
		return e
	}
	routes, e := p.Policy.Prefixes()
	if e != nil {
		return e
	}
	if p.Policy.Mode != "" {
		return runApps(ctx, c, p, cfg, sec, dev, uint64(luid), exe, ep)
	}
	plan := firewallPlan(p.Policy, ep, exe, cfg.Provider, cfg.DNS, routes)
	plan = c.permitted.extend(plan, ep, exe)
	if e = persist(crashPlan(plan, p.Policy.Kill)); e != nil {
		return fmt.Errorf("постоянная защита WFP — %w", e)
	}
	fw, e := wf.New(&wf.Options{Name: "xsteer", Dynamic: true})
	if e != nil {
		return fmt.Errorf("WFP — %w", e)
	}
	defer fw.Close()
	if e = install(fw, uint64(luid), plan, nil); e != nil {
		return fmt.Errorf("защита WFP — %w", e)
	}
	c.Logf("Включена защита WFP, блокировка IPv6 — %t. Защита при обрыве — %t", !p.Policy.AllowIPv6 || p.Policy.Kill || !p.Policy.Full, p.Policy.Kill)
	// /32 исключает неявный маршрут к целой сети помимо выбранных подсетей.
	addr := ip(cfg.Addr).String()
	if e = tun.SetAddr(name, addr+"/32"); e != nil {
		return fmt.Errorf("адрес Wintun — %w", e)
	}
	mtu := wire.MTUDefault
	if cfg.MTU > 0 {
		mtu = min(mtu, cfg.MTU)
	}
	if e = dev.SetMTU(mtu); e != nil {
		return e
	}
	dns := cfg.DNS
	if cfg.Provider {
		stop, e := StartDNS(ctx, p, physical, "127.0.0.1:53")
		if e != nil {
			return fmt.Errorf("xdns или порт 53 — %w", e)
		}
		defer stop()
		dns = []string{"127.0.0.1"}
		c.Logf("xdns подключён, открытого запасного резолвера нет")
	} else if len(dns) == 0 {
		c.Logf("Профиль xs:// без DNS. Остаётся системный резолвер")
	} else {
		for _, server := range dns {
			routes = append(routes, server+"/32")
		}
	}
	defer tun.TeardownRoutes(name)
	if len(dns) > 0 {
		if e = tun.SetDNS(name, dns); e != nil {
			return fmt.Errorf("настройка DNS — %w", e)
		}
	}
	full, e := tun.SetupRoutes(name, routes, nil)
	if e != nil {
		return e
	}
	if len(p.Policy.Apps) > 0 {
		// Только сокеты прокси принудительно выбирают этот запасной маршрут.
		route := netip.MustParsePrefix("0.0.0.0/0")
		gw := netip.IPv4Unspecified()
		if e = luid.AddRoute(route, gw, 60000); e != nil {
			return e
		}
		defer luid.DeleteRoute(route, gw)
		row, e := luid.Interface()
		if e != nil {
			return e
		}
		control := func(_, _ string, raw syscall.RawConn) error {
			var inner error
			if err := raw.Control(func(fd uintptr) {
				inner = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, 31, int(bits.ReverseBytes32(row.InterfaceIndex)))
			}); err != nil {
				return err
			}
			return inner
		}
		stop, e := startProxy(ctx, addr, control)
		if e != nil {
			return e
		}
		defer stop()
		c.Logf("Прокси выбранных приложений — SOCKS5 127.0.0.1:%d", ProxyPort)
	}
	return c.runClient(ctx, cfg, sec, dev, full, p.Policy.Kill, physical)
}
