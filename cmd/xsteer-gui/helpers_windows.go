package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/lxn/walk"
	d "github.com/lxn/walk/declarative"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/internal/desktop"
	"github.com/splify2/xsteer/invite"
	"github.com/splify2/xsteer/service"
	"github.com/splify2/xsteer/xlink"
	"golang.org/x/sys/windows/registry"
)

func (a *app) warn(e error) { a.problem = e; a.showProblem() }
func (a *app) currentProblem() error {
	if a.problem != nil {
		return a.problem
	}
	if _, ok := a.selected(); ok && !a.expanded && a.tabs.CurrentIndex() == 0 {
		return a.serviceError
	}
	return nil
}
func (a *app) showProblem() {
	err := a.currentProblem()
	a.message.SetText(desktop.FriendlyError(err))
	a.dismiss.SetVisible(a.problem != nil)
	a.notice.SetVisible(err != nil)
}
func (a *app) details() {
	if e := a.currentProblem(); e != nil {
		walk.MsgBox(a.mw, "Подробнее", e.Error(), walk.MsgBoxIconInformation)
	}
}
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
	a.problem = nil
	a.showProblem()
	a.activity.SetText(title)
	a.buttons()
	go func() {
		done, e := work(ctx)
		a.mw.Synchronize(func() {
			a.cancel = nil
			a.stopJob.SetText("Отменить")
			a.buttons()
			switch {
			case ctx.Err() != nil:
				a.activity.SetText("Отменено")
			case e != nil:
				a.activity.SetText("")
				a.warn(e)
			default:
				a.activity.SetText("")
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
			a.showAdvanced(false)
			return
		}
		if p.AwaitingAddress {
			a.requestApproval(true)
			return
		}
		if a.guest {
			a.showAdvanced(false)
			a.tabs.SetCurrentIndex(2)
			return
		}
		if !a.saveSettings() {
			return
		}
		p, _ = a.selected()
		p.Selected = p.ChooseNode(a.report, a.transportMode(), time.Now())
		_, s, e := p.TunnelConfig()
		if e != nil {
			a.warn(e)
			return
		}
		s.Wipe()
		cmd = desktop.Command{Action: "start", Profile: &p}
	}
	a.job("Обращение к службе…", func(ctx context.Context) (func(), error) {
		var measured map[string]time.Duration
		if cmd.Profile != nil && cmd.Profile.AutoNode {
			measured = cmd.Profile.Latencies(ctx)
			p := cmd.Profile.Choose(measured)
			cmd.Profile = &p
		}
		st, e := desktop.Call(ctx, cmd)
		if e == nil && st.Error != "" {
			e = errors.New(st.Error)
		}
		return func() {
			if measured != nil {
				a.latencies = measured
				a.refresh()
			}
			a.display(st, nil)
		}, e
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
		a.nodeMenu(nil, -1)
		a.guest = false
		a.modern = false
		a.servers.rows = nil
		a.servers.box.SetModel([]string{})
		a.key.SetText("")
		a.detail.SetText("Добавьте профиль в разделе «Сети».")
		a.routes.SetText("")
		a.setApps(nil)
		a.results.SetText("")
		a.setMode(allTraffic)
		a.children.SetChecked(false)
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
	a.receive.SetText(desktop.ReceiveText(c.ReceiveKbps))
	a.guest = c.Provider && len(c.Trust.Chain) == 0 && !p.AwaitingAddress && c.TokenLabel != ""
	dir, _ := xlink.Verify(c.SignedNodes, c.Trust, uint64(time.Now().Unix()))
	a.showServers(p, dir)
	mode := map[string]int{"tcp": 1, "quic": 2}[c.Transport]
	if !c.Provider {
		mode = 1
	}
	a.transport.SetCurrentIndex(mode)
	namesSNI := dir.WorkingNames(c.Trust.Root)
	a.sni.SetModel(namesSNI)
	a.sni.SetCurrentIndex(slices.Index(namesSNI, c.SNI))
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
		desc += "   ·   Нужна регистрация в разделе «Сети»"
	}
	if !c.Provider && len(c.DNS) == 0 {
		desc += "   ·   Системный DNS без xdns"
	}
	a.detail.SetText(desc)
	a.setMode(scopeOf(p.Policy))
	a.children.SetChecked(p.Policy.Children)
	a.doh.SetChecked(p.Policy.BlockDoH)
	a.kill.SetChecked(p.Policy.Kill)
	a.routes.SetText(p.Policy.Routes)
	a.setApps(p.Policy.Apps)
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
	a.latencies = nil
	a.refresh()
}
func (a *app) applyReceive() bool {
	p, ok := a.selected()
	if !ok || !a.modern || a.state.Active {
		return true
	}
	next, e := p.SetReceive(a.receive.Text())
	if e != nil {
		a.warn(e)
		return false
	}
	if next.Config != p.Config && !a.replace(next) {
		return false
	}
	a.activity.SetText("Скорость приёма сохранена")
	return true
}
func (a *app) selectNode() {
	if a.changing {
		return
	}
	p, ok := a.selected()
	if !ok {
		return
	}
	idx, mode := a.servers.box.CurrentIndex(), a.transport.CurrentIndex()
	if idx < 0 || idx >= len(a.servers.rows) || mode < 0 || a.state.Active {
		return
	}
	if p.PreferredKey == "" {
		p.PreferredKey = p.Nodes[p.Selected].Key
	}
	node := a.servers.rows[idx].Index
	p.AutoNode = node < 0
	if !p.AutoNode {
		p.Selected = node
	}
	p, e := p.SetTransport(a.transportMode())
	if e == nil && a.sni.CurrentIndex() >= 0 {
		p, e = p.SetSNI(a.sni.Text())
	}
	if e != nil {
		a.warn(e)
		a.refresh()
		return
	}
	if !a.replace(p) {
		a.refresh()
		return
	}
	// Смена ноды не сбрасывает ещё не сохранённые галочки программ.
	if a.trayNodes != nil {
		list := a.trayNodes.Menu().Actions()
		for i := 0; i < list.Len(); i++ {
			list.At(i).SetChecked(i == idx)
		}
	}
}
func (a *app) transportMode() string {
	switch a.transport.CurrentIndex() {
	case 1:
		return "tcp"
	case 2:
		return "quic"
	}
	return "auto"
}
func (a *app) savePolicy() {
	if a.offline() && a.saveSettings() {
		a.problem = nil
		a.showProblem()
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
		a.latencies = nil
		a.refresh()
		if len(v.Profiles) == 0 {
			a.showAdvanced(false)
		}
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

func (a *app) enterLink(k walk.Key) {
	if k == walk.KeyReturn {
		a.importLink()
	}
}
func (a *app) importLink() { a.add(a.link.Text(), true) }
func (a *app) openQR()     { a.openImport(true) }
func (a *app) importFile() { a.openImport(false) }
func (a *app) openImport(quick bool) {
	filter := "Профили и QR|*.conf;*.link;*.txt;*.png;*.jpg;*.jpeg|Все файлы|*.*"
	if quick {
		filter = "QR-код|*.png;*.jpg;*.jpeg"
	}
	path := a.file("Открыть приглашение", filter)
	if path == "" || !a.offline() {
		return
	}
	a.job("Читаем приглашение…", func(ctx context.Context) (func(), error) {
		f, e := os.Open(path)
		if e != nil {
			return nil, e
		}
		defer f.Close()
		raw, e := desktop.ReadImport(f)
		return func() {
			if quick {
				a.link.SetText(raw)
			} else {
				a.manual.SetText(raw)
			}
			a.add(raw, quick)
		}, e
	})
}

func (a *app) askPIN() string {
	var dlg *walk.Dialog
	var input *walk.LineEdit
	var ok, cancel *walk.PushButton
	var pin string
	_, e := (d.Dialog{AssignTo: &dlg, Title: "PIN приглашения", DefaultButton: &ok, CancelButton: &cancel, MinSize: d.Size{Width: 350}, Layout: d.VBox{}, Children: []d.Widget{
		d.Label{Text: "Введите PIN, переданный вместе со ссылкой"},
		d.LineEdit{AssignTo: &input, Accessibility: accessible("PIN приглашения"), PasswordMode: true, MaxLength: 128},
		row(d.HSpacer{}, d.PushButton{AssignTo: &ok, Text: "Продолжить", OnClicked: func() { pin = input.Text(); dlg.Accept() }}, d.PushButton{AssignTo: &cancel, Text: "Отмена", OnClicked: func() { dlg.Cancel() }}),
	}}).Run(a.mw)
	if e != nil {
		a.warn(e)
	}
	return pin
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
func (a *app) add(raw string, quick bool) {
	if !a.offline() {
		return
	}
	raw = strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	var pin, name, password string
	if quick {
		if !strings.HasPrefix(raw, invite.Prefix) {
			a.warn(invite.ErrLink)
			a.link.SetFocus()
			return
		}
	} else {
		pin, name = a.root.Text(), strings.TrimSpace(a.label.Text())
	}
	if invite.MayNeedPIN(raw) {
		if quick {
			password = a.invitePIN.Text()
			a.invitePIN.SetText("")
			if password == "" {
				a.pinRow.SetVisible(true)
				a.invitePIN.SetFocus()
				return
			}
		} else {
			password = a.askPIN()
			if password == "" {
				return
			}
		}
	}
	a.job("Проверяем приглашение…", func(ctx context.Context) (func(), error) {
		p, e := desktop.ImportWithPIN(ctx, raw, pin, password, nil)
		if e != nil {
			return nil, e
		}
		if name != "" {
			p.Name = name
		}
		return func() {
			v := a.vault
			if current, ok := a.selected(); ok && p.AwaitingAddress && strings.HasPrefix(strings.TrimSpace(raw), "xsboot://") {
				merged, err := current.AddNodes(p)
				if err == nil && len(merged.Nodes) > len(current.Nodes) && a.confirm("Добавить ноды провайдера в профиль «"+current.Name+"» и сохранить ключ устройства? Если выбрать «Нет», будет создан отдельный профиль.") {
					if a.replace(merged) {
						a.afterImport()
						a.showAdvanced(false)
						a.tabs.SetCurrentIndex(0)
					}
					return
				}
			}
			// Повторно запросить одноразовый токен из-за совпадения меток нельзя.
			base := p.Name
			for n := 2; slices.ContainsFunc(v.Profiles, func(prev desktop.Profile) bool { return strings.EqualFold(prev.Name, p.Name) }); n++ {
				if len(base) > 240 {
					base = "Сеть xsteer"
				}
				p.Name = fmt.Sprintf("%s (%d)", base, n)
			}
			v.Current = len(v.Profiles)
			v.Profiles = append(v.Profiles, p)
			v.AutoConnect = false
			if a.save(v) {
				a.auto.SetChecked(false)
				a.afterImport()
				a.showAdvanced(false)
				a.tabs.SetCurrentIndex(0)
				if a.guest {
					a.tabs.SetCurrentIndex(2)
				} else if quick {
					a.toggle()
				}
			}
		}, nil
	})
}

func (a *app) afterImport() {
	a.report = desktop.Report{}
	a.latencies = nil
	a.link.SetText("")
	a.manual.SetText("")
	a.invitePIN.SetText("")
	a.root.SetText("")
	a.label.SetText("")
	a.refresh()
}

func (a *app) enroll() { a.requestApproval(false) }
func (a *app) requestApproval(connect bool) {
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
						a.activity.SetText("Доступ получен")
						if connect {
							a.toggle()
						}
					}
				}, e
			}
			a.mw.Synchronize(func() {
				a.activity.SetText("Ждём одобрения администратора. Проверяем каждые 15 с.")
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
