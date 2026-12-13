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

// TableView передаёт локальные пути в SHGetFileInfo для системных значков.
// Отмеченные пути сохраняются, даже если процесс успел завершиться.
type programList struct {
	walk.TableModelBase
	rows, selected []string
	warn           func(error)
}

func (m *programList) RowCount() int { return len(m.rows) }
func (m *programList) Value(row, col int) any {
	path := m.rows[row]
	if col == 0 {
		return appvpn.Name(path)
	}
	return path
}
func (m *programList) Image(i int) any { return m.rows[i] }
func index(paths []string, path string) int {
	return slices.IndexFunc(paths, func(v string) bool { return strings.EqualFold(path, v) })
}
func (m *programList) Checked(i int) bool { return index(m.selected, m.rows[i]) >= 0 }
func (m *programList) SetChecked(i int, on bool) error {
	path := m.rows[i]
	pos := index(m.selected, path)
	if on && pos < 0 {
		if len(m.selected) >= 16 {
			err := errors.New("Уже выбрано 16 программ — снимите одну галочку")
			m.warn(err)
			return err
		}
		m.selected = append(m.selected, path)
	} else if !on && pos >= 0 {
		m.selected = slices.Delete(m.selected, pos, pos+1)
	}
	m.PublishRowChanged(i)
	return nil
}

func (a *app) appsPage() d.TabPage {
	a.programs.warn = a.warn
	return page("Приложения",
		row(d.Label{Text: "Через VPN"}, d.ComboBox{AssignTo: &a.scope, Accessibility: accessible("Через VPN"), StretchFactor: 1, Model: []string{"Только выбранные", "Все, кроме выбранных", "Весь трафик"}}),
		d.TextLabel{AssignTo: &a.hint, MinSize: d.Size{Width: 425}},
		d.TableView{AssignTo: &a.apps, Accessibility: accessible("Программы. Пробел меняет выбор"), Model: &a.programs, CheckBoxes: true, NotSortableByHeaderClick: true, StretchFactor: 1, MinSize: d.Size{Height: 118}, Columns: []d.TableViewColumn{{Title: "Программа", Width: 212}, {Title: "Путь", Width: 285}}},
		row(d.PushButton{AssignTo: &a.fromFile, Text: "Добавить программу…", OnClicked: a.pickApp}, d.PushButton{AssignTo: &a.refreshExe, Text: "Обновить", OnClicked: a.refreshProcesses}, d.HSpacer{}, d.PushButton{AssignTo: &a.saveApps, Text: "Сохранить", OnClicked: a.savePolicy}))
}

func (a *app) extraModes() d.Widget {
	return d.Composite{Layout: d.VBox{MarginsZero: true, Spacing: 9}, Children: []d.Widget{
		row(label("Режим"), d.ComboBox{AssignTo: &a.extra, Accessibility: accessible("Дополнительный режим"), Model: []string{"Как в разделе «Приложения»", "Подсети IPv4", "SOCKS5 для приложений"}, StretchFactor: 1}),
		row(label("Подсети"), d.LineEdit{AssignTo: &a.routes, Accessibility: accessible("Подсети IPv4"), CueBanner: "10.77.0.0/24, 192.168.10.0/24"}),
		row(label("Правило по имени"), d.LineEdit{AssignTo: &a.exeName, Accessibility: accessible("Имя EXE"), MaxLength: 512, CueBanner: "browser.exe"}, button("Добавить", func() { a.addApp(strings.TrimSpace(a.exeName.Text())) })),
		row(d.CheckBox{AssignTo: &a.children, Text: "Включать дочерние процессы"}, d.CheckBox{AssignTo: &a.doh, Text: "Блокировать известные адреса DoH"}, d.HSpacer{}),
		row(d.CheckBox{AssignTo: &a.kill, Text: "Блокировать прямой выход при обрыве связи"}, d.HSpacer{}, button("Сохранить", a.savePolicy)),
	}}
}

func (a *app) refreshProcesses() {
	ps, e := appvpn.Processes()
	if e != nil {
		a.warn(fmt.Errorf("список процессов — %w", e))
		return
	}
	m := &a.programs
	m.rows = slices.Clone(m.selected)
	seen := map[string]bool{}
	for _, p := range m.selected {
		seen[strings.ToLower(p)] = true
	}
	for _, p := range ps {
		key := strings.ToLower(p.Path)
		if !seen[key] {
			seen[key] = true
			m.rows = append(m.rows, p.Path)
		}
	}
	slices.SortFunc(m.rows[len(m.selected):], func(l, r string) int {
		return strings.Compare(strings.ToLower(appvpn.Name(l)), strings.ToLower(appvpn.Name(r)))
	})
	m.PublishRowsReset()
}

func (a *app) setApps(paths []string) {
	a.programs.selected = slices.Clone(paths)
	a.programs.rows = slices.Clone(paths)
	a.programs.PublishRowsReset()
	if a.tabs.CurrentIndex() == 1 {
		a.refreshProcesses()
	}
}
func (a *app) pickApp() {
	if path := a.file("Выберите программу", "Программы (*.exe)|*.exe"); path != "" {
		a.addApp(path)
	}
}
func (a *app) addApp(path string) {
	if a.state.Active || a.mode() == subnets || a.mode() == allTraffic {
		return
	}
	if !appvpn.ValidEXE(path, a.mode() != socks) {
		a.warn(errors.New("Выберите программу с расширением .exe"))
		return
	}
	m := &a.programs
	i := index(m.rows, path)
	if i < 0 {
		m.rows = append(m.rows, path)
		i = len(m.rows) - 1
		m.PublishRowsReset()
	}
	if m.SetChecked(i, true) == nil {
		a.apps.SetCurrentIndex(i)
		a.exeName.SetText("")
	}
}
func (a *app) mode() int {
	switch a.extra.CurrentIndex() {
	case 1:
		return subnets
	case 2:
		return socks
	}
	return a.scope.CurrentIndex()
}
func (a *app) setMode(mode int) {
	prev := a.changing
	a.changing = true
	defer func() { a.changing = prev }()
	if mode <= allTraffic {
		a.scope.SetCurrentIndex(mode)
		a.extra.SetCurrentIndex(0)
	} else {
		a.scope.SetCurrentIndex(-1)
		a.extra.SetCurrentIndex(mode - allTraffic)
	}
}
func (a *app) simpleMode() {
	if a.changing || a.scope.CurrentIndex() < 0 {
		return
	}
	a.setMode(a.scope.CurrentIndex())
	a.modeChanged()
}
func (a *app) advancedMode() {
	if a.changing {
		return
	}
	if a.extra.CurrentIndex() == 0 && a.scope.CurrentIndex() < 0 {
		a.setMode(allTraffic)
	} else if a.extra.CurrentIndex() > 0 {
		a.setMode(a.mode())
	}
	a.modeChanged()
}
func (a *app) tunnelControls() {
	mode := a.mode()
	transparent := mode == onlyApps || mode == exceptApps
	editable := !a.state.Active && len(a.vault.Profiles) > 0
	apps := editable && (transparent || mode == socks)
	a.extra.SetEnabled(editable)
	a.routes.SetEnabled(editable && (mode == subnets || mode == socks))
	a.kill.SetEnabled(editable && !transparent)
	a.children.SetEnabled(editable && transparent)
	a.doh.SetEnabled(editable && transparent)
	a.exeName.SetEnabled(editable && transparent)
	a.apps.SetEnabled(apps)
	a.fromFile.SetEnabled(apps)
	a.saveApps.SetEnabled(editable)
}
func (a *app) modeChanged() {
	a.tunnelControls()
	mode := a.mode()
	switch mode {
	case onlyApps, exceptApps:
		a.kill.SetChecked(true)
		switch {
		case runtime.GOARCH != "amd64" || !a.modern:
			a.hint.SetText("Для этого устройства выберите SOCKS5 в «Дополнительно» или весь трафик.")
		case mode == exceptApps:
			a.hint.SetText("Отметьте программы, которые будут работать напрямую.")
		default:
			a.hint.SetText("Отметьте программы для VPN. Остальные будут работать напрямую.")
		}
	case socks:
		a.hint.SetText("Включён SOCKS5. Отметьте программы и настройте в них прокси 127.0.0.1:10808.")
	case subnets:
		a.hint.SetText("Сейчас через VPN идут только подсети из профиля. Выберите режим для программ выше.")
	case allTraffic:
		a.hint.SetText("Все программы используют VPN. Чтобы выбрать отдельные, смените режим.")
	}
}

func (a *app) saveSettings() bool {
	if !a.applyReceive() {
		return false
	}
	p, ok := a.selected()
	if !ok {
		return false
	}
	mode := a.mode()
	policy := desktop.Policy{Full: mode == allTraffic, Kill: a.kill.Checked()}
	switch mode {
	case onlyApps, exceptApps:
		if runtime.GOARCH != "amd64" || !a.modern {
			a.showAdvanced(false)
			a.tabs.SetCurrentIndex(1)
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
		policy.Apps = slices.Clone(a.programs.selected)
	case socks:
		if len(a.programs.selected) == 0 {
			a.showAdvanced(false)
			a.tabs.SetCurrentIndex(1)
			a.warn(errors.New("добавьте EXE для SOCKS5"))
			return false
		}
		policy.Apps = slices.Clone(a.programs.selected)
		fallthrough
	case allTraffic, subnets:
		policy.Routes = strings.TrimSpace(a.routes.Text())
	default:
		return false
	}
	if _, e := policy.Prefixes(); e != nil {
		a.showAdvanced(false)
		a.tabs.SetCurrentIndex(1)
		a.warn(e)
		return false
	}
	p.Policy = policy
	return a.replace(p)
}
