package main

import (
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"

	"github.com/lxn/walk"
	d "github.com/lxn/walk/declarative"
	"github.com/splify2/xsteer/internal/appvpn"
	"github.com/splify2/xsteer/internal/desktop"
)

const (
	onlyApps = iota
	exceptApps
	allTraffic
	subnets
	socks
)

func scopeOf(p desktop.Policy) int {
	switch {
	case p.Mode == appvpn.Only:
		return onlyApps
	case p.Mode == appvpn.Except:
		return exceptApps
	case p.Full:
		return allTraffic
	case len(p.Apps) > 0:
		return socks
	default:
		return subnets
	}
}

func (a *app) tunnelPage() d.TabPage {
	return page("Туннель",
		row(label("Режим"), d.ComboBox{AssignTo: &a.scope, StretchFactor: 1, Model: []string{
			"Только выбранные приложения через VPN", "Все, кроме выбранных", "Весь трафик", "Подсети IPv4", "SOCKS5 для приложений (запасной режим)",
		}}),
		d.TextLabel{AssignTo: &a.hint, MinSize: d.Size{Width: 580, Height: 38}},
		row(label("Приложение"), d.ComboBox{AssignTo: &a.running, Editable: true, MaxLength: 512, StretchFactor: 1, ToolTipText: "Выберите запущенный процесс или введите имя, например browser.exe"},
			d.PushButton{AssignTo: &a.refreshExe, Text: "Обновить", OnClicked: a.refreshProcesses},
			d.PushButton{AssignTo: &a.addExe, Text: "Добавить", OnClicked: a.addProcess},
			d.PushButton{AssignTo: &a.fromFile, Text: "Из файла…", OnClicked: a.pickApp}),
		d.ListBox{AssignTo: &a.apps, StretchFactor: 1, MinSize: d.Size{Height: 58}, OnCurrentIndexChanged: func() {
			if i := a.apps.CurrentIndex(); i >= 0 && i < len(a.paths) {
				a.apps.SetToolTipText(a.paths[i])
			}
		}},
		row(d.CheckBox{AssignTo: &a.children, Text: "Включать дочерние процессы"}, d.CheckBox{AssignTo: &a.doh, Text: "Блокировать известные адреса DoH"}, d.HSpacer{}, d.PushButton{AssignTo: &a.removeExe, Text: "Убрать", OnClicked: a.removeApp}),
		row(label("Подсети"), d.LineEdit{AssignTo: &a.routes, CueBanner: "10.77.0.0/24, 192.168.10.0/24"}),
		row(d.CheckBox{AssignTo: &a.kill, Text: "Блокировать прямой выход при обрыве связи"}, d.HSpacer{}, d.PushButton{Text: "Сохранить настройки", MinSize: d.Size{Width: 160, Height: 30}, OnClicked: a.savePolicy}))
}

func (a *app) refreshProcesses() {
	ps, e := appvpn.Processes()
	if e != nil {
		a.warn(fmt.Errorf("список процессов — %w", e))
		return
	}
	slices.SortFunc(ps, func(l, r appvpn.Process) int {
		return strings.Compare(strings.ToLower(appvpn.Name(l.Path)), strings.ToLower(appvpn.Name(r.Path)))
	})
	var names []string
	a.processPaths = nil
	for _, p := range ps {
		names = append(names, fmt.Sprintf("%s  ·  PID %d", appvpn.Name(p.Path), p.PID))
		a.processPaths = append(a.processPaths, p.Path)
	}
	a.running.SetModel(names)
	a.running.SetCurrentIndex(-1)
	a.running.SetText("")
}
func (a *app) setApps(paths []string) {
	a.paths = slices.Clone(paths)
	a.apps.SetModel(a.paths)
}
func (a *app) addProcess() {
	s := strings.TrimSpace(a.running.Text())
	if i := a.running.CurrentIndex(); i >= 0 && i < len(a.processPaths) {
		s = a.processPaths[i]
	}
	a.addApp(s)
}
func (a *app) pickApp() {
	if path := a.file("Выберите программу", "Программы (*.exe)|*.exe"); path != "" {
		a.addApp(path)
	}
}
func (a *app) addApp(path string) {
	if !appvpn.ValidEXE(path, a.scope.CurrentIndex() != socks) {
		a.warn(errors.New("выберите запущенный процесс или файл. В WinDivert можно ввести имя с расширением .exe"))
		return
	}
	for i, prev := range a.paths {
		if strings.EqualFold(path, prev) {
			a.apps.SetCurrentIndex(i)
			return
		}
	}
	if len(a.paths) >= 16 {
		a.warn(errors.New("в списке уже 16 приложений"))
		return
	}
	a.setApps(append(a.paths, path))
	a.apps.SetCurrentIndex(len(a.paths) - 1)
	a.running.SetCurrentIndex(-1)
	a.running.SetText("")
}
func (a *app) removeApp() {
	if i := a.apps.CurrentIndex(); i >= 0 && i < len(a.paths) {
		a.setApps(slices.Delete(slices.Clone(a.paths), i, i+1))
		a.apps.SetCurrentIndex(min(i, len(a.paths)-1))
	}
}

func (a *app) tunnelControls() {
	mode := a.scope.CurrentIndex()
	transparent := mode == onlyApps || mode == exceptApps
	editable := !a.state.Active
	apps := editable && (transparent || mode == socks)
	a.routes.SetEnabled(editable && (mode == subnets || mode == socks))
	a.kill.SetEnabled(editable && !transparent)
	a.children.SetEnabled(editable && transparent)
	a.doh.SetEnabled(editable && transparent)
	a.running.SetEnabled(apps)
	a.apps.SetEnabled(apps)
	for _, b := range []*walk.PushButton{a.addExe, a.fromFile, a.removeExe, a.refreshExe} {
		b.SetEnabled(apps)
	}
}

func (a *app) modeChanged() {
	a.tunnelControls()
	mode := a.scope.CurrentIndex()
	if (mode == onlyApps || mode == exceptApps || mode == socks) && a.processPaths == nil {
		a.refreshProcesses()
	}
	switch mode {
	case onlyApps, exceptApps:
		a.kill.SetChecked(true)
		switch {
		case runtime.GOARCH != "amd64":
			a.hint.SetText("Для ARM64 нет подписанного WinDivert 2.2.2. Выберите запасной режим SOCKS5.")
		case !a.modern && len(a.vault.Profiles) != 0:
			a.hint.SetText("Для WinDivert нужен профиль xsteer 2 с xdns. Для этого профиля выберите SOCKS5.")
		default:
			direction := "В VPN идут только приложения из списка."
			if mode == exceptApps {
				direction = "Приложения из списка выходят напрямую."
			}
			a.hint.SetText(direction + " Выберите процесс или введите имя EXE. WinDivert защищает TCP и UDP, блокирует IPv6 для VPN. Собственные запросы на порт 53 идут через xdns. Общий DNS Windows не меняется.")
		}
	case socks:
		a.hint.SetText("Выберите EXE и укажите в программе SOCKS5 127.0.0.1:10808. Работает только TCP. Прямой выход выбранных программ заблокирован. Подсети действуют для всех.")
	case subnets:
		a.hint.SetText("Укажите сети IPv4 через запятую. Они действуют для всех приложений. IPv6 блокируется. В xsteer 2 системный DNS идёт через xdns.")
	case allTraffic:
		a.hint.SetText("Все приложения используют VPN для IPv4. IPv6 блокируется. В xsteer 2 системный DNS идёт через xdns.")
	}
}

func (a *app) saveSettings() bool {
	p, ok := a.selected()
	if !ok {
		return false
	}
	mode := a.scope.CurrentIndex()
	policy := desktop.Policy{Full: mode == allTraffic, Kill: a.kill.Checked()}
	switch mode {
	case onlyApps, exceptApps:
		if runtime.GOARCH != "amd64" || !a.modern {
			a.tabs.SetCurrentIndex(2)
			a.warn(errors.New(a.hint.Text()))
			return false
		}
		policy.Mode = appvpn.Only
		if mode == exceptApps {
			policy.Mode = appvpn.Except
		}
		policy.Kill = true
		policy.Children = a.children.Checked()
		policy.BlockDoH = a.doh.Checked()
		policy.Apps = slices.Clone(a.paths)
	case socks:
		if len(a.paths) == 0 {
			a.tabs.SetCurrentIndex(2)
			a.warn(errors.New("добавьте EXE для SOCKS5"))
			return false
		}
		policy.Apps = slices.Clone(a.paths)
		fallthrough
	case allTraffic, subnets:
		policy.Routes = strings.TrimSpace(a.routes.Text())
	default:
		return false
	}
	if _, e := policy.Prefixes(); e != nil {
		a.tabs.SetCurrentIndex(2)
		a.warn(e)
		return false
	}
	p.Policy = policy
	return a.replace(p)
}
