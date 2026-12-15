package desktop

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/internal/appvpn"
	"github.com/splify2/xsteer/service"
	"github.com/splify2/xsteer/tun"
	"github.com/splify2/xsteer/wire"
	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

type appGuard struct {
	permitted       endpoints
	mu              sync.Mutex
	rules           appvpn.Rules
	ep              netip.AddrPort
	exe, systemHost string
	luid            uint64
	dynamic, up     bool
	paths           []string
	fw              *wf.Session
}

func (g *appGuard) refresh(up bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.apply(up)
}
func (g *appGuard) apply(up bool) error {
	var ps []appvpn.Process
	var err error
	if g.dynamic {
		if ps, err = appvpn.Processes(); err != nil {
			return err
		}
	}
	paths := g.rules.Paths(ps)
	// Сохраняем увиденные AppID при выходе процесса. При аварии защита
	// известного пути продолжит действовать и для следующего запуска.
	if g.rules.Mode == appvpn.Only {
		for _, path := range g.paths {
			if !slices.Contains(paths, path) {
				paths = append(paths, path)
			}
		}
	}
	// WFP получает AppID только для существующего файла. Программа из списка,
	// которой нет на диске, не может работать, и защищать её нечего; одна такая
	// строка не должна снимать защиту с остальных. Список перепроверяется каждую
	// секунду (watch), поэтому появившаяся программа сразу получает правила.
	paths = slices.DeleteFunc(paths, func(path string) bool {
		_, e := os.Stat(path)
		return e != nil
	})
	slices.Sort(paths)
	if g.fw != nil && up == g.up && slices.Equal(paths, g.paths) {
		return nil
	}
	if g.fw == nil || !slices.Equal(paths, g.paths) {
		if err = persist(g.permitted.extend(appFirewall(g.rules.Mode, paths, g.ep, g.exe, g.systemHost, false), g.ep, g.exe)); err != nil {
			return err
		}
	}
	next, err := wf.New(&wf.Options{Name: "xsteer", Dynamic: true})
	if err != nil {
		return err
	}
	if err = install(next, g.luid, g.permitted.extend(appFirewall(g.rules.Mode, paths, g.ep, g.exe, g.systemHost, up), g.ep, g.exe), nil); err != nil {
		next.Close()
		return err
	}
	// При замене сначала ставим все новые правила, включая исключения
	// для службы. Старые снимаются только после успешной установки.
	if g.fw != nil {
		g.fw.Close()
	}
	g.fw, g.up, g.paths = next, up, paths
	return nil
}
func (g *appGuard) watch(ctx context.Context, fail func(error)) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			g.mu.Lock()
			err := g.apply(g.up)
			g.mu.Unlock()
			if err != nil {
				fail(err)
				return
			}
		}
	}
}

func runApps(ctx context.Context, c *Controller, p Profile, cfg *conf.Conf, sec *conf.Secrets, dev tun.Device, luid uint64, exe string, ep netip.AddrPort) error {
	if runtime.GOARCH != "amd64" {
		return errors.New("для ARM64 нет подписанного WinDivert 2.2.2. Выберите режим «Весь компьютер»")
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	policy := p.Policy
	g := appGuard{permitted: c.permitted, rules: appvpn.NewRules(policy.Mode, policy.Apps, policy.Children), exe: exe, systemHost: filepath.Join(system, "svchost.exe"), ep: ep, luid: luid, dynamic: policy.Children}
	for _, s := range policy.Apps {
		if appvpn.Name(s) == s {
			g.dynamic = true
		}
	}
	if err = g.refresh(false); err != nil {
		return fmt.Errorf("защита приложений WFP — %w", err)
	}
	defer func() { g.fw.Close() }()
	addr := ip(cfg.Addr)
	if err = tun.SetAddr(dev.Name(), addr.String()+"/32"); err != nil {
		return fmt.Errorf("адрес Wintun — %w", err)
	}
	mtu := wire.MTUDefault
	if cfg.MTU > 0 {
		mtu = min(mtu, cfg.MTU)
	}
	if err = dev.SetMTU(mtu); err != nil {
		return err
	}
	resolver := &resolver{p: p, ctl: physical, cache: service.Cache{}}
	live, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	traffic, closeTraffic, err := appvpn.Open(ctx, dev, appvpn.Options{
		Rules: g.rules, Address: addr, Node: ep, AllowNode: c.permitted.permits, SystemHost: g.systemHost,
		BlockDoH: policy.BlockDoH, Query: resolver.query, Guard: g.refresh, Fail: cancel,
	})
	if err != nil {
		return fmt.Errorf("WinDivert недоступен. Выберите режим «Весь компьютер». Причина — %w", err)
	}
	defer resolver.close()
	closeTraffic = sync.OnceFunc(closeTraffic)
	defer closeTraffic()
	defer tun.TeardownRoutes(dev.Name())
	{
		var wg sync.WaitGroup
		wg.Go(func() { g.watch(ctx, cancel) })
		defer wg.Wait()
	}
	c.Logf("WinDivert включён. TCP и UDP, блокировка IPv6 и защита при обрыве для приложений VPN. Собственные запросы приложений VPN по TCP/UDP 53 идут через xdns")
	err = c.runClient(live, cfg, sec, traffic, false, true, physical)
	if ctx.Err() == nil {
		if cause := context.Cause(live); cause != nil {
			err = cause
		}
		// Даже при отказе чтения драйвера защита остаётся до команды
		// пользователя. Обычный обрыв xtun обрабатывается внутри client.Run.
		if e := g.refresh(false); e != nil {
			err = errors.Join(err, e)
		} else {
			// Не оставляем захват NETWORK без читателя после отказа драйвера.
			closeTraffic()
		}
		c.Logf("Сбой перехвата или туннеля — %v. Нажмите «Отключить»", err)
		c.mu.Lock()
		c.status.Error = "Сбой WinDivert или туннеля. Нажмите «Отключить». Подробности в журнале."
		c.current = nil
		c.mu.Unlock()
		<-ctx.Done()
	}
	return err
}
