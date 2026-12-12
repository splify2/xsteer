package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lxn/walk"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/internal/desktop"
	"github.com/splify2/xsteer/service"
	"golang.org/x/sys/windows/registry"
)

func (a *app) warn(e error) { walk.MsgBox(a.mw, "xsteer", e.Error(), walk.MsgBoxIconWarning) }
func (a *app) confirm(question string) bool {
	return walk.MsgBox(a.mw, "xsteer", question, walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) == walk.DlgCmdYes
}
func (a *app) selected() (desktop.Profile, bool) {
	if len(a.vault.Profiles) == 0 {
		return desktop.Profile{}, false
	}
	return a.vault.Profiles[a.vault.Current], true
}

func (a *app) offline() bool {
	if a.state.Active {
		a.warn(errors.New("сначала отключите туннель"))
		return false
	}
	return a.cancel == nil
}

func (a *app) job(title string, work func(context.Context) (func(), error)) {
	if a.cancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	a.activity.SetText(title)
	a.buttons()
	go func() {
		done, e := work(ctx)
		a.mw.Synchronize(func() {
			a.cancel = nil
			a.buttons()
			switch {
			case ctx.Err() != nil:
				a.activity.SetText("Отменено")
			case e != nil:
				a.activity.SetText("Операция прервана")
				a.warn(e)
			default:
				a.activity.SetText("Готово")
				if done != nil {
					done()
				}
			}
			cancel()
		})
	}()
}

func (a *app) toggle() {
	if a.cancel != nil {
		return
	}
	cmd := desktop.Command{Action: "stop"}
	if !a.state.Active {
		p, ok := a.selected()
		if !ok {
			a.tabs.SetCurrentIndex(1)
			return
		}
		if p.AwaitingAddress {
			a.tabs.SetCurrentIndex(1)
			a.warn(errors.New("сначала завершите регистрацию устройства"))
			return
		}
		if !a.saveSettings() {
			return
		}
		p, _ = a.selected()
		_, s, e := p.TunnelConfig()
		if e != nil {
			a.tabs.SetCurrentIndex(1)
			a.warn(e)
			return
		}
		s.Wipe()
		cmd = desktop.Command{Action: "start", Profile: &p}
	}
	a.job("Обращение к службе…", func(ctx context.Context) (func(), error) {
		st, e := desktop.Call(ctx, cmd)
		if e == nil && st.Error != "" {
			e = errors.New(st.Error)
		}
		return func() { a.display(st, nil) }, e
	})
}

func (a *app) save(v desktop.Vault) bool {
	if e := a.store.Save(v); e != nil {
		a.warn(e)
		return false
	}
	a.vault = v
	return true
}
func (a *app) replace(p desktop.Profile) bool {
	v := a.vault
	v.Profiles = append([]desktop.Profile(nil), v.Profiles...)
	v.Profiles[v.Current] = p
	return a.save(v)
}
func (a *app) refresh() {
	a.changing = true
	defer func() { a.changing = false; a.buttons() }()
	names := []string{}
	for _, p := range a.vault.Profiles {
		names = append(names, p.Name)
	}
	a.profiles.SetModel(names)
	p, ok := a.selected()
	if !ok {
		a.info.SetText("Для регистрации добавьте ссылку или откройте профиль провайдера.")
		a.nodes.SetModel([]string{})
		a.key.SetText("")
		a.detail.SetText("Добавьте профиль в разделе «Доступ».")
		a.routes.SetText("")
		a.apps.SetText("")
		a.results.SetText("")
		a.full.SetChecked(false)
		a.kill.SetChecked(false)
		a.modeChanged()
		return
	}
	a.profiles.SetCurrentIndex(a.vault.Current)
	c, s, e := p.Open()
	if e != nil {
		a.warn(e)
		return
	}
	defer s.Wipe()
	a.modern = c.Provider
	nodes := []string{}
	for _, n := range p.Nodes {
		text := n.Endpoint
		for _, v := range a.report.Results {
			if v.Node == n.Endpoint && v.Service == "xtun" && v.Mbps > 0 {
				text += fmt.Sprintf("   %s %.0f мс / %.1f Мбит/с", strings.ToUpper(v.Transport), v.RTTms, v.Mbps)
			}
		}
		nodes = append(nodes, text)
	}
	a.nodes.SetModel(nodes)
	a.nodes.SetCurrentIndex(p.Selected)
	mode := map[string]int{"tcp": 1, "quic": 2}[c.Transport]
	if !c.Provider {
		mode = 1
	}
	a.transport.SetCurrentIndex(mode)
	a.key.SetText(conf.KeyEncode(desktop.Public(s)))
	r, _ := p.Diagnostics()
	text := r.Text()
	if c.Provider {
		text += "Корень CA   " + conf.KeyEncode(c.Trust.Root) + "\n"
	}
	text += "Нода   " + conf.KeyEncode(c.Peers[0].Pub)
	a.info.SetText(crlf(text))
	desc := fmt.Sprintf("xsteer %d   ·   %s", r.Version, r.KeyExchange)
	if c.Provider && len(c.Trust.Chain) == 0 {
		desc += "   ·   Нужна регистрация в разделе «Доступ»"
	}
	if !c.Provider && len(c.DNS) == 0 {
		desc += "   ·   Системный DNS без xdns"
	}
	a.detail.SetText(desc)
	a.full.SetChecked(p.Policy.Full)
	a.kill.SetChecked(p.Policy.Kill)
	a.routes.SetText(p.Policy.Routes)
	a.apps.SetText(strings.Join(p.Policy.Apps, "|"))
	a.modeChanged()
	a.results.SetText(crlf(a.report.Text()))
	if a.report.At.IsZero() {
		a.results.SetText("Результаты появятся после проверки.")
	}
}

func crlf(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")
}
func (a *app) selectProfile() {
	if a.changing {
		return
	}
	v := a.vault
	i := a.profiles.CurrentIndex()
	if i < 0 || i >= len(v.Profiles) {
		return
	}
	v.Current = i
	a.save(v)
	a.report = desktop.Report{}
	a.refresh()
}
func (a *app) selectNode() {
	if a.changing {
		return
	}
	p, ok := a.selected()
	if !ok {
		return
	}
	idx, mode := a.nodes.CurrentIndex(), a.transport.CurrentIndex()
	if idx < 0 || idx >= len(p.Nodes) || mode < 0 {
		return
	}
	p.Selected = idx
	p, e := p.SetTransport([]string{"auto", "tcp", "quic"}[mode])
	if e != nil {
		a.warn(e)
	} else {
		a.replace(p)
	}
	a.refresh()
}
func (a *app) modeChanged() {
	a.routes.SetEnabled(!a.full.Checked())
	a.apps.SetEnabled(!a.full.Checked())
}
func (a *app) saveSettings() bool {
	p, ok := a.selected()
	if !ok {
		return false
	}
	p.Policy = desktop.Policy{Full: a.full.Checked(), Kill: a.kill.Checked(), Routes: strings.TrimSpace(a.routes.Text())}
	if !p.Policy.Full && strings.TrimSpace(a.apps.Text()) != "" {
		for _, s := range strings.Split(a.apps.Text(), "|") {
			p.Policy.Apps = append(p.Policy.Apps, strings.TrimSpace(s))
		}
	}
	if _, e := p.Policy.Prefixes(); e != nil {
		a.tabs.SetCurrentIndex(2)
		a.warn(e)
		return false
	}
	return a.replace(p)
}
func (a *app) savePolicy() {
	if a.offline() && a.saveSettings() {
		a.activity.SetText("Настройки туннеля сохранены")
	}
}

func (a *app) remove() {
	p, ok := a.selected()
	if !ok || !a.offline() || !a.confirm("Удалить профиль «"+p.Name+"» и его ключ с этого компьютера?") {
		return
	}
	v := a.vault
	v.Profiles = append(append([]desktop.Profile{}, v.Profiles[:v.Current]...), v.Profiles[v.Current+1:]...)
	v.Current = 0
	v.AutoConnect = false
	if a.save(v) {
		a.auto.SetChecked(false)
		a.report = desktop.Report{}
		a.refresh()
	}
}

func (a *app) file(title, filter string) string {
	dlg := walk.FileDialog{Title: title, Filter: filter}
	ok, e := dlg.ShowOpen(a.mw)
	if e != nil {
		a.warn(e)
	}
	if !ok {
		return ""
	}
	return dlg.FilePath
}

func (a *app) pickApp() {
	if a.full.Checked() {
		a.warn(errors.New("снимите флажок полного туннеля"))
		return
	}
	path := a.file("Выберите программу", "Программы (*.exe)|*.exe")
	if path != "" {
		a.apps.SetText(strings.Trim(a.apps.Text()+"|"+path, "|"))
	}
}

func (a *app) importLink() { a.add(a.link.Text(), "") }
func (a *app) importFile() {
	path := a.file("Импорт профиля или QR", "Профили и QR|*.conf;*.link;*.txt;*.png;*.jpg;*.jpeg|Все файлы|*.*")
	if path != "" {
		a.add("", path)
	}
}
func readSmall(path string, max int64) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if int64(len(b)) > max {
		return nil, errors.New("слишком большой файл")
	}
	return b, e
}
func (a *app) importRoot() {
	path := a.file("Открытый ключ CA в base64", "Публичный ключ|*.pub;*.txt|Все файлы|*.*")
	if path == "" {
		return
	}
	b, e := readSmall(path, 256)
	if e != nil {
		a.warn(e)
		return
	}
	key, e := conf.KeyDecodeURL(strings.TrimSpace(string(b)))
	if e != nil {
		a.warn(e)
		return
	}
	a.root.SetText(conf.KeyEncode(key))
}
func (a *app) add(raw, path string) {
	if !a.offline() {
		return
	}
	pin, name := a.root.Text(), strings.TrimSpace(a.label.Text())
	a.job("Импорт профиля…", func(ctx context.Context) (func(), error) {
		if path != "" {
			f, e := os.Open(path)
			if e != nil {
				return nil, e
			}
			defer f.Close()
			raw, e = desktop.ReadImport(f)
			if e != nil {
				return nil, e
			}
		}
		p, e := desktop.Import(ctx, raw, pin, nil)
		if e != nil {
			return nil, e
		}
		if name != "" {
			p.Name = name
		}
		return func() {
			v := a.vault
			if current, ok := a.selected(); ok && p.AwaitingAddress {
				merged, err := current.AddNodes(p)
				if err == nil && len(merged.Nodes) > len(current.Nodes) && a.confirm("Добавить ноды провайдера в профиль «"+current.Name+"» и сохранить ключ устройства? Если выбрать «Нет», будет создан отдельный профиль.") {
					if a.replace(merged) {
						a.afterImport()
						a.tabs.SetCurrentIndex(0)
					}
					return
				}
			}
			for _, prev := range v.Profiles {
				if strings.EqualFold(prev.Name, p.Name) {
					a.warn(errors.New("такое имя уже занято, укажите другое"))
					return
				}
			}
			v.Current = len(v.Profiles)
			v.Profiles = append(v.Profiles, p)
			v.AutoConnect = false
			if a.save(v) {
				a.auto.SetChecked(false)
				a.afterImport()
				if a.modern {
					a.tabs.SetCurrentIndex(1)
				} else {
					a.tabs.SetCurrentIndex(0)
				}
			}
		}, nil
	})
}

func (a *app) afterImport() {
	a.report = desktop.Report{}
	a.link.SetText("")
	a.root.SetText("")
	a.label.SetText("")
	a.refresh()
}

func (a *app) enroll() {
	p, ok := a.selected()
	if !ok || !a.offline() {
		return
	}
	a.job("Отправляем заявку xlink…", func(ctx context.Context) (func(), error) {
		for {
			next, e := p.Enroll(ctx)
			if !errors.Is(e, service.Pending) {
				return func() {
					if a.replace(next) {
						a.refresh()
						a.activity.SetText("Сертификат и адрес получены")
					}
				}, e
			}
			a.mw.Synchronize(func() {
				a.activity.SetText("Ожидаем одобрения. Сверьте ключ у провайдера. Повтор через 15 с.")
			})
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(15 * time.Second):
			}
		}
	})
}
func (a *app) revokeList() {
	p, ok := a.selected()
	if !ok || !a.offline() {
		return
	}
	a.job("Запрашиваем список отзывов…", func(ctx context.Context) (func(), error) {
		next, e := p.Revocations(ctx)
		return func() {
			if a.replace(next) {
				a.refresh()
			}
		}, e
	})
}
func (a *app) revoke() {
	p, ok := a.selected()
	if !ok || !a.offline() {
		return
	}
	if !a.confirm("Заблокировать ключ в этом профиле? Для отзыва во всей сети передайте открытый ключ провайдеру.") {
		return
	}
	next, e := p.BlockLocal()
	if e != nil {
		a.warn(e)
		return
	}
	if a.replace(next) {
		a.refresh()
		a.activity.SetText("Ключ заблокирован в профиле. У провайдера запросите отзыв.")
	}
}

func (a *app) check() {
	p, ok := a.selected()
	if !ok || !a.offline() {
		return
	}
	host, hash := strings.TrimSpace(a.host.Text()), strings.TrimSpace(a.hash.Text())
	a.job("Проверяем ноды…", func(ctx context.Context) (func(), error) {
		report, e := p.Check(ctx, host, hash, func(msg string) { a.mw.Synchronize(func() { a.activity.SetText("Проверка   " + msg) }) })
		return func() { a.report = report; a.refresh() }, e
	})
}
func (a *app) saveFile(name string, b []byte) {
	d := walk.FileDialog{Title: "Сохранить", Flags: 2, FilePath: name, Filter: "Все файлы|*.*"}
	ok, e := d.ShowSave(a.mw)
	if ok && e == nil {
		e = os.WriteFile(d.FilePath, b, 0600)
	}
	if e != nil {
		a.warn(e)
	}
}
func (a *app) export(json bool) {
	if a.report.At.IsZero() {
		a.warn(errors.New("сначала запустите проверку"))
		return
	}
	if json {
		b, e := a.report.JSON()
		if e != nil {
			a.warn(e)
			return
		}
		a.saveFile("xsteer.json", b)
	} else {
		a.saveFile("xsteer.txt", []byte(crlf(a.report.Text())))
	}
}

const startupKey = `Software\Microsoft\Windows\CurrentVersion\Run`

func loginEnabled() bool {
	k, e := registry.OpenKey(registry.CURRENT_USER, startupKey, registry.QUERY_VALUE)
	if e != nil {
		return false
	}
	defer k.Close()
	_, _, e = k.GetStringValue("xsteer")
	return e == nil
}
func (a *app) onLogin() {
	k, _, e := registry.CreateKey(registry.CURRENT_USER, startupKey, registry.SET_VALUE)
	if e == nil {
		defer k.Close()
		if a.login.Checked() {
			var path string
			path, e = os.Executable()
			if e == nil {
				e = k.SetStringValue("xsteer", `"`+filepath.Clean(path)+`"`)
			}
		} else {
			e = k.DeleteValue("xsteer")
		}
	}
	if e != nil {
		a.login.SetChecked(loginEnabled())
		a.warn(e)
	}
}
func (a *app) onAuto() {
	v := a.vault
	v.AutoConnect = a.auto.Checked() && len(v.Profiles) > 0
	a.save(v)
	a.auto.SetChecked(a.vault.AutoConnect)
}
