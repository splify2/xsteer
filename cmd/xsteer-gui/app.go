package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/splify2/xsteer/internal/appvpn"
	"github.com/splify2/xsteer/internal/desktop"
	"github.com/splify2/xsteer/invite"
	"github.com/splify2/xsteer/service"
	"github.com/splify2/xsteer/xlink"
)

var UpdateKey string
var Build = "0"

type platform interface {
	post(func())
	scan()
	file(title, filter string, save bool) (string, error)
	copyLog(string) error
	login(bool) error
	confirm(string) bool
	install(string, desktop.Package) error
}

// Состоянием владеет поток окна. Фоновые задачи работают с копиями
// профиля и возвращают результат в очередь окна через post.
type app struct {
	platform
	ctx                              context.Context
	call                             func(context.Context, desktop.Command) (desktop.Status, error)
	store                            desktop.Store
	vault                            desktop.Vault
	view                             uiState
	status                           desktop.Status
	sample                           time.Time
	serviceErr, problem              error
	dismissed                        string
	directory                        xlink.Directory
	latency                          map[string]time.Duration
	running                          map[string]program
	added, checked                   []string
	joining, importing, modern       bool
	qr                               string
	autoConnect, polling, submitting bool
	epoch                            uint64
	connecting                       context.CancelFunc
	nextUpdate                       time.Time
	update                           *availableUpdate
}

func (a *app) init() error {
	v, err := a.store.Load()
	if err != nil {
		return err
	}
	a.vault = v
	a.autoConnect = v.AutoConnect && len(v.Profiles) > 0
	a.view.Downloads = []download{}
	a.view.Version = Build
	return a.refresh()
}

func (a *app) handle(ac action) {
	a.problem = nil
	if err := a.act(ac); err != nil {
		a.problem = err
	}
}

var errActive = errors.New("сначала отключите туннель")
var errBusy = errors.New("дождитесь завершения операции")

func (a *app) act(ac action) error {
	p, ok := a.selected()
	switch ac.Name {
	case "dismiss":
		if a.serviceErr != nil {
			a.dismissed = a.serviceErr.Error()
		}
		return nil
	case "copyLog":
		return a.copyLog(strings.Join(a.snapshot().Log, "\r\n"))
	case "connect":
		a.autoConnect = false
		a.dismissed = ""
		if a.connecting != nil {
			a.connecting()
			return nil
		}
		if a.submitting || a.status.Stopping {
			return nil
		}
		if a.status.Active {
			a.command(desktop.Command{Action: "stop"})
			return nil
		}
		if !ok {
			return errAction
		}
		if a.view.Profile.Guest {
			return nil
		}
		return a.connect(p)
	case "opt":
		if ac.Key == "autostart" {
			if err := a.login(ac.On); err != nil {
				return err
			}
			a.view.Options.Autostart = ac.On
			return nil
		}
	case "download":
		if !ok || !a.modern {
			return errAction
		}
		return a.download(p, ac.Src)
	case "checkUpdate":
		if !ok || !a.modern {
			return errAction
		}
		return a.checkUpdate(p, false)
	}
	if a.status.Active || a.connecting != nil || a.submitting {
		return errActive
	}
	if a.importing {
		return errBusy
	}
	if !ok {
		switch ac.Name {
		case "openQR":
			path, err := a.file("Открыть приглашение", "QR-код|*.png;*.jpg;*.jpeg", false)
			if path == "" || err != nil {
				return err
			}
			a.importing = true
			go func() {
				raw, err := readQR(path)
				a.post(func() {
					a.importing = false
					if err != nil {
						a.problem = err
						return
					}
					a.qr = strings.TrimSpace(raw)
					a.problem = a.join(a.qr, "")
				})
			}()
			return nil
		case "join":
			if ac.Link == "" && a.view.Join.PIN {
				ac.Link = a.qr
			} else {
				a.qr = ""
			}
			return a.join(ac.Link, ac.PIN)
		}
		return errAction
	}
	switch ac.Name {
	case "install":
		return a.installUpdate(p)
	case "newProfile":
		return a.switchProfile(-1)
	case "server":
		p.AutoNode = ac.ID == "auto"
		if !p.AutoNode {
			idx := slices.IndexFunc(p.Nodes, func(n desktop.Node) bool { return n.Endpoint == ac.ID })
			if idx < 0 {
				return errAction
			}
			if p.PreferredKey == "" {
				p.PreferredKey = p.Nodes[p.Selected].Key
			}
			p.Selected = idx
		}
	case "mode":
		if ac.Mode == "all" {
			if p.Policy.Mode != "" {
				a.checked = slices.Clone(p.Policy.Apps)
			}
			if !p.Policy.Full {
				p.Policy = desktop.Policy{Full: true, Kill: true, BlockDoH: p.Policy.BlockDoH}
			}
		} else {
			if runtime.GOARCH != "amd64" || !a.modern {
				return errors.New("для этого устройства режим по приложениям недоступен")
			}
			if p.Policy.Mode == "" {
				p.Policy = desktop.Policy{Apps: slices.Clone(a.checked), BlockDoH: p.Policy.BlockDoH}
			}
			p.Policy.Mode = appvpn.Mode(ac.Mode)
			p.Policy.Kill = true
		}
	case "addApp", "app":
		if p.Policy.Mode == "" {
			return errAction
		}
		if ac.Name == "addApp" {
			path, err := a.file("Выберите программу", "Программы|*.exe", false)
			if err != nil || path == "" {
				return err
			}
			if !appvpn.ValidEXE(path, false) {
				return errors.New("выберите локальный файл .exe")
			}
			ac.Path, ac.On = path, true
		} else if !slices.ContainsFunc(a.programs(p.Policy.Apps), func(r program) bool { return r.Path == ac.Path }) {
			return errAction
		}
		apps := slices.Clone(p.Policy.Apps)
		i := slices.IndexFunc(apps, func(v string) bool { return strings.EqualFold(ac.Path, v) })
		if ac.On && i < 0 {
			apps = append(apps, ac.Path)
		}
		if !ac.On && i >= 0 {
			apps = slices.Delete(apps, i, i+1)
		}
		if len(apps) > 16 {
			return errors.New("уже выбрано 16 программ")
		}
		p.Policy.Apps = apps
		if !slices.Contains(a.added, ac.Path) {
			a.added = append(a.added, ac.Path)
		}
	case "opt":
		var err error
		switch ac.Key {
		case "kill":
			if a.view.Options.LockKill {
				return errAction
			}
			p.Policy.Kill = ac.On
			if ac.On {
				p.Policy.AllowIPv6 = false
			}
		case "v6":
			if a.view.Options.LockV6 {
				return errAction
			}
			if !ac.On && !a.confirm("Разрешить IPv6 напрямую, вне VPN?") {
				return nil
			}
			p.Policy.AllowIPv6 = !ac.On
		case "rate":
			if !a.modern {
				return errors.New("для этого устройства настройка скорости недоступна")
			}
			if ac.Value == "0" {
				ac.Value = desktop.AutoReceive
			}
			p, err = p.SetReceive(ac.Value)
		case "transport":
			p, err = p.SetTransport(ac.Value)
		default:
			return errAction
		}
		if err != nil {
			return err
		}
	default:
		return errAction
	}
	if err := a.replace(p); err != nil {
		return err
	}
	if ac.Name == "addApp" {
		a.scan()
	}
	return nil
}

func (a *app) switchProfile(i int) error {
	if a.status.Active || a.connecting != nil || a.submitting {
		return errActive
	}
	if a.importing || a.view.Updating != "" || slices.ContainsFunc(a.view.Downloads, func(d download) bool { return d.State == "run" }) {
		return errBusy
	}
	if i >= len(a.vault.Profiles) {
		return errAction
	}
	if i >= 0 {
		v := a.vault
		v.Current = i
		if err := a.store.Save(v); err != nil {
			return err
		}
		a.vault = v
	}
	a.joining = i < 0
	a.autoConnect = false
	a.added, a.checked, a.latency = nil, nil, nil
	a.qr, a.view.Join.PIN = "", false
	a.update, a.view.Update, a.view.UpdateNote = nil, nil, ""
	a.view.Downloads = []download{}
	return a.refresh()
}

func readQR(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return desktop.ReadImport(f)
}

func (a *app) join(link, pin string) error {
	a.view.Join.PIN = false
	if !strings.HasPrefix(link, invite.Prefix) || len(link) > invite.MaxLength {
		a.qr = ""
		return invite.ErrLink
	}
	a.view.Join.PIN = invite.MayNeedPIN(link)
	if a.view.Join.PIN && pin == "" {
		return nil
	}
	if !a.view.Join.PIN {
		pin = ""
	}
	a.importing = true
	go func() {
		p, err := desktop.ImportWithPIN(a.ctx, link, "", pin, nil)
		a.post(func() {
			a.importing = false
			if err != nil {
				a.problem = err
				return
			}
			v := a.vault
			base := p.Name
			if len(base) > 240 {
				base = "Сеть xsteer"
			}
			for i := 2; slices.ContainsFunc(v.Profiles, func(prev desktop.Profile) bool { return strings.EqualFold(prev.Name, p.Name) }); i++ {
				p.Name = fmt.Sprintf("%s (%d)", base, i)
			}
			v.Current = len(v.Profiles)
			v.Profiles = append(slices.Clone(v.Profiles), p)
			v.AutoConnect = false
			a.joining = false
			if err := a.save(v); err != nil {
				a.joining = len(a.vault.Profiles) > 0
				a.problem = err
				return
			}
			a.qr, a.view.Join.PIN = "", false
			a.scan()
			if !a.view.Profile.Guest && !a.status.Active {
				a.problem = a.connect(p)
			}
		})
	}()
	return nil
}

func (a *app) connect(p desktop.Profile) error {
	if !p.AwaitingAddress {
		_, sec, err := p.TunnelConfig()
		if err != nil {
			return err
		}
		sec.Wipe()
	}
	ctx, cancel := context.WithCancel(a.ctx)
	a.connecting = cancel
	go func() {
		var latency map[string]time.Duration
		var err error
		if p.AwaitingAddress {
			for ctx.Err() == nil {
				p2, e := p.Enroll(ctx)
				if !errors.Is(e, service.Pending) {
					p, err = p2, e
					break
				}
				select {
				case <-ctx.Done():
				case <-time.After(15 * time.Second):
				}
			}
		} else if p.AutoNode {
			latency = p.Latencies(ctx)
		}
		a.post(func() {
			a.connecting = nil
			defer cancel()
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				a.problem = err
				return
			}
			if a.view.Profile.Pending {
				if err := a.replace(p); err != nil {
					a.problem = err
					return
				}
				a.problem = a.connect(p)
				return
			}
			if latency != nil {
				a.latency = latency
				a.servers(p)
				p.Selected = p.ChooseNode(desktop.Report{}, a.view.Options.Transport, time.Now())
				p = p.Choose(latency)
			}
			if !a.status.Active {
				a.command(desktop.Command{Action: "start", Profile: &p})
			}
		})
	}()
	return nil
}

// Отбрасываем опрос, запущенный до команды start/stop. В частности,
// запоздалый ответ «выключено» не должен снять признак подключения.
func (a *app) command(cmd desktop.Command) {
	a.epoch++
	a.submitting = true
	go func() {
		st, err := a.call(a.ctx, cmd)
		a.post(func() {
			a.submitting = false
			a.applyStatus(st, err, time.Now())
			if err != nil {
				a.problem = err
			} else if st.Error != "" {
				a.problem = errors.New(st.Error)
			}
		})
	}()
}

func (a *app) poll() {
	if a.polling || a.submitting {
		return
	}
	a.polling = true
	epoch := a.epoch
	go func() {
		st, err := a.call(a.ctx, desktop.Command{Action: "status"})
		a.post(func() {
			a.polling = false
			if epoch != a.epoch {
				return
			}
			now := time.Now()
			a.applyStatus(st, err, now)
			p, ok := a.selected()
			if !ok {
				return
			}
			if a.autoConnect && err == nil {
				a.autoConnect = false
				if !st.Active && a.connecting == nil && !a.view.Profile.Guest {
					a.problem = a.connect(p)
				}
			}
			if a.vault.AutoUpdate && UpdateKey != "" && a.modern && now.After(a.nextUpdate) && a.view.Updating == "" {
				a.nextUpdate = now.Add(24 * time.Hour)
				_ = a.checkUpdate(p, true)
			}
		})
	}()
}
