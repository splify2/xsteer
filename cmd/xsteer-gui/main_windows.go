// Окно работает от имени пользователя. Только служба управляет Wintun.
package main

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"image"
	_ "image/png"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lxn/walk"
	d "github.com/lxn/walk/declarative"
	"github.com/splify2/xsteer/internal/desktop"
	"github.com/splify2/xsteer/invite"
)

//go:generate go run github.com/akavel/rsrc@v0.10.2 -arch amd64 -manifest xsteer-gui.exe.manifest -ico xsteer.ico -o rsrc_windows_amd64.syso
//go:generate go run github.com/akavel/rsrc@v0.10.2 -arch arm64 -manifest xsteer-gui.exe.manifest -ico xsteer.ico -o rsrc_windows_arm64.syso

//go:embed xsteer.png
var iconPNG []byte

// Открытый ключ издателя и монотонный номер сборки задаёт сборочный скрипт.
var UpdateKey string
var Build = "0"

type app struct {
	receive                *walk.ComboBox
	saveReceive            *walk.PushButton
	servers                serverList
	serverTitle            *walk.CustomWidget
	latencies              map[string]time.Duration
	source                 *walk.LineEdit
	speed                  *walk.Label
	bar                    *walk.ProgressBar
	downSrc, downFile      string
	updateAuto             *walk.CheckBox
	nextUpdate             time.Time
	mw                     *walk.MainWindow
	tray                   *walk.NotifyIcon
	trayNodes, trayConnect *walk.Action

	tabs, advanced                          *walk.TabWidget
	welcome, pinRow, notice                 *walk.Composite
	expand, connect, stopJob, more, dismiss *walk.PushButton
	title, speeds, activity, summary        *walk.Label
	message, detail, routeState, hint       *walk.TextLabel

	profiles, transport, sni, scope, extra                                 *walk.ComboBox
	link, manual, root, label, key, routes, host, hash, invitePIN, exeName *walk.LineEdit
	children, kill, auto, login, doh                                       *walk.CheckBox

	apps                           *walk.TableView
	programs                       programList
	fromFile, refreshExe, saveApps *walk.PushButton
	info, results, log             lines

	store      desktop.Store
	vault      desktop.Vault
	report     desktop.Report
	state      desktop.Status
	lastSample time.Time

	expanded, changing, online, first, autostart, modern, guest bool
	problem, serviceError                                       error
	cancel                                                      context.CancelFunc
}

func accessible(name string) d.Accessibility { return d.Accessibility{Name: name} }
func font(size int) d.Font                   { return d.Font{Family: "Segoe UI", PointSize: size, Bold: true} }
func row(w ...d.Widget) d.Widget {
	return d.Composite{Layout: d.HBox{MarginsZero: true, Spacing: 9}, Children: w}
}
func label(s string) d.Widget { return d.Label{Text: s, MinSize: d.Size{Width: 115}} }
func button(s string, f func()) d.Widget {
	return d.PushButton{Text: s, OnClicked: f, MinSize: d.Size{Width: 96, Height: 30}}
}
func page(title string, w ...d.Widget) d.TabPage {
	return d.TabPage{Title: title, Layout: d.VBox{Spacing: 12, Margins: d.Margins{Left: 18, Right: 18, Top: 18, Bottom: 18}}, Children: w}
}
func head(s string) d.Widget {
	return d.Label{Text: s, Font: d.Font{Family: "Segoe UI", PointSize: 12, Bold: true}}
}

// Для вывода используем список. В Wine многострочный EDIT при замене
// диагностического текста целиком мог аварийно завершать процесс.
type lines struct {
	view *walk.ListBox
	text string
}

func (l *lines) Text() string { return l.text }
func (l *lines) SetText(s string) {
	if s == l.text {
		return
	}
	l.text = s
	var model []string
	for _, line := range strings.Split(s, "\r\n") {
		r := []rune(line)
		for len(r) > 82 {
			cut := 82
			for cut > 35 && r[cut] != ' ' {
				cut--
			}
			if cut == 35 {
				cut = 82
			}
			model = append(model, string(r[:cut]))
			r = r[cut:]
		}
		model = append(model, string(r))
	}
	l.view.SetModel(model)
}
func output(to *lines, name string) d.Widget {
	return d.ListBox{Accessibility: accessible(name), AssignTo: &to.view, StretchFactor: 1, Font: d.Font{Family: "Consolas", PointSize: 10}, ToolTipText: "Двойной щелчок копирует весь текст", OnItemActivated: func() { walk.Clipboard().SetText(to.text) }}
}

func (a *app) window(icon *walk.Icon) error {
	return (d.MainWindow{
		AssignTo: &a.mw, Title: "xsteer", Icon: icon,
		Font:       d.Font{Family: "Segoe UI", PointSize: 10},
		Background: d.SystemColorBrush{Color: walk.SysColorWindow},
		MinSize:    d.Size{Width: 555, Height: 360}, Size: d.Size{Width: 620, Height: 412},
		Layout: d.VBox{Spacing: 14, Margins: d.Margins{Left: 24, Right: 24, Top: 18, Bottom: 16}},
		Children: []d.Widget{
			row(d.ImageView{Image: icon, Mode: d.ImageViewModeZoom, MinSize: d.Size{Width: 38, Height: 38}, MaxSize: d.Size{Width: 38, Height: 38}}, d.Label{Text: "xsteer", Font: font(18)}, d.HSpacer{}, d.PushButton{AssignTo: &a.expand, MinSize: d.Size{Width: 142}, Text: "Дополнительно…", OnClicked: func() { a.showAdvanced(!a.expanded) }}),
			d.Composite{AssignTo: &a.welcome, StretchFactor: 1, Layout: d.VBox{Spacing: 15, Margins: d.Margins{Left: 16, Right: 16}}, Children: []d.Widget{
				d.VSpacer{},
				d.TextLabel{MinSize: d.Size{Width: 440}, Text: "Вставьте ссылку-приглашение или откройте QR", Font: font(15)},
				row(d.LineEdit{AssignTo: &a.link, Accessibility: accessible("Ссылка-приглашение"), MaxLength: invite.MaxLength, PasswordMode: true, CueBanner: "xs2://2/…", Font: d.Font{Family: "Segoe UI", PointSize: 13}, StretchFactor: 1, OnTextChanged: func() {
					if a.pinRow != nil {
						a.pinRow.SetVisible(false)
						a.invitePIN.SetText("")
					}
				}, OnKeyDown: a.enterLink}, button("Открыть QR…", a.openQR)),
				d.Composite{AssignTo: &a.pinRow, Visible: false, Layout: d.HBox{MarginsZero: true}, Children: []d.Widget{
					d.Label{Text: "PIN приглашения"}, d.LineEdit{AssignTo: &a.invitePIN, Accessibility: accessible("PIN приглашения"), PasswordMode: true, MaxLength: 128, OnKeyDown: a.enterLink}}},
				d.PushButton{Text: "Подключиться", Font: font(14), MinSize: d.Size{Height: 52}, OnClicked: a.importLink},
				d.VSpacer{},
			}},
			d.TabWidget{AssignTo: &a.tabs, Visible: false, StretchFactor: 1, Pages: []d.TabPage{
				page("Главная", d.VSpacer{},
					d.Label{AssignTo: &a.title, Font: font(20), TextAlignment: d.AlignCenter, Text: "Отключено"},
					d.CustomWidget{AssignTo: &a.serverTitle, PaintPixels: a.drawServer, InvalidatesOnResize: true, MinSize: d.Size{Height: 32}},
					d.Label{AssignTo: &a.summary, TextAlignment: d.AlignCenter, Text: "Сеть"},
					d.Label{AssignTo: &a.speeds, TextAlignment: d.AlignCenter, Font: font(11)},
					d.VSpacer{},
					d.PushButton{AssignTo: &a.connect, Text: "Подключить", Font: font(16), MinSize: d.Size{Height: 60}, OnClicked: a.toggle},
					row(d.ListBox{AssignTo: &a.servers.box, Accessibility: accessible("Сервер"), ItemStyler: &a.servers, Model: []string{}, StretchFactor: 5, MinSize: d.Size{Height: 92}}, button("Задержка", a.measureServers))),
				a.appsPage(), a.downloadsPage(),
			}},
			a.advancedPages(),
			d.Composite{AssignTo: &a.notice, Visible: false, Layout: d.HBox{MarginsZero: true}, Children: []d.Widget{
				d.TextLabel{AssignTo: &a.message, MinSize: d.Size{Width: 350}, StretchFactor: 1},
				d.PushButton{AssignTo: &a.more, Text: "Подробнее", OnClicked: a.details},
				d.PushButton{AssignTo: &a.dismiss, Text: "Закрыть", OnClicked: func() { a.problem = nil; a.showProblem() }}}},
			row(d.Label{AssignTo: &a.activity, StretchFactor: 1}, d.HSpacer{}, d.PushButton{AssignTo: &a.stopJob, Text: "Отменить", Visible: false, OnClicked: func() {
				if a.cancel != nil {
					a.cancel()
				}
			}}),
		},
	}).Create()
}

func (a *app) advancedPages() d.Widget {
	return d.TabWidget{AssignTo: &a.advanced, Visible: false, StretchFactor: 1, Pages: []d.TabPage{
		page("Сети",
			row(label("Профиль"), d.ComboBox{AssignTo: &a.profiles, Accessibility: accessible("Профиль"), StretchFactor: 1}, button("Удалить", a.remove)),
			row(label("Имя сети"), d.LineEdit{AssignTo: &a.label, Accessibility: accessible("Имя новой сети"), MaxLength: 48, CueBanner: "Можно оставить пустым"}),
			row(label("Корень CA"), d.LineEdit{AssignTo: &a.root, Accessibility: accessible("Корень CA"), MaxLength: 90, CueBanner: "Для ручной сверки или старых ссылок"}, button("Из файла", a.importRoot)),
			row(label("Новая ссылка"), d.LineEdit{AssignTo: &a.manual, Accessibility: accessible("Ссылка для импорта"), MaxLength: invite.MaxLength, PasswordMode: true}, button("Добавить", func() { a.add(a.manual.Text(), false) }), button("Файл или QR", a.importFile)),
			row(label("Открытый ключ"), d.LineEdit{AssignTo: &a.key, Accessibility: accessible("Открытый ключ"), ReadOnly: true}, button("Копировать", func() { walk.Clipboard().SetText(a.key.Text()) })),
			output(&a.info, "Параметры профиля"),
			row(button("Регистрация / продление", a.enroll), button("Получить отзывы", a.revokeList), button("Заблокировать здесь", a.revoke), d.HSpacer{})),
		page("Туннель",
			row(label("Скорость приёма"), d.ComboBox{AssignTo: &a.receive, Accessibility: accessible("Скорость приёма"), Editable: true, Model: []string{desktop.AutoReceive, "10", "25", "50", "100", "250", "500", "1000"}, MaxLength: 20, StretchFactor: 2}, d.Label{Text: "Мбит/с"}, d.PushButton{AssignTo: &a.saveReceive, Text: "Сохранить", OnClicked: func() { a.applyReceive() }}),
			row(label("Транспорт"), d.ComboBox{AssignTo: &a.transport, Accessibility: accessible("Транспорт"), Model: []string{"Авто · QUIC, затем TCP", "TCP", "QUIC"}}, d.Label{Text: "SNI"}, d.ComboBox{AssignTo: &a.sni, Accessibility: accessible("SNI"), StretchFactor: 2}),
			d.TextLabel{AssignTo: &a.detail, MinSize: d.Size{Width: 460}}, d.TextLabel{AssignTo: &a.routeState, MinSize: d.Size{Width: 460}},
			a.extraModes(),
			d.VSpacer{},
			d.CheckBox{AssignTo: &a.login, Text: "Открывать xsteer при входе в Windows", OnClicked: a.onLogin},
			row(d.CheckBox{AssignTo: &a.auto, Text: "Подключаться при запуске", OnClicked: a.onAuto}, d.HSpacer{}, button("Снять защиту", a.unlock))),
		page("Диагностика",
			row(label("Имя для xdns"), d.LineEdit{AssignTo: &a.host, Accessibility: accessible("Имя для xdns"), Text: "example.com", MaxLength: 253}),
			row(label("Объект xdown"), d.LineEdit{AssignTo: &a.hash, Accessibility: accessible("Объект xdown"), CueBanner: "SHA-256, иначе пропустить", MaxLength: 64}),
			d.TextLabel{MinSize: d.Size{Width: 460}, Text: "Проверка занимает слот туннеля. Для xlossless нужен эхо-сервер. xlink может создать заявку. Отчёт содержит адреса нод и отпечатки сертификатов."},
			output(&a.results, "Результаты диагностики"), row(button("Проверить все ноды", a.check), d.HSpacer{}, button("Сохранить JSON", func() { a.export(true) }), button("Сохранить текст", func() { a.export(false) }))),
		page("Журнал", output(&a.log, "Журнал службы"), row(d.HSpacer{}, button("Сохранить журнал", func() { a.saveFile("xsteer.log", []byte(a.log.Text())) }))),
		page("Обновление", head("Сборка "+Build),
			d.TextLabel{MinSize: d.Size{Width: 460}, Text: "Флаги Twemoji © Twitter, Inc. и другие авторы, CC BY 4.0. PNG из Twemoji Country Flags, © TalkJS, MIT. https://github.com/twitter/twemoji · https://creativecommons.org/licenses/by/4.0/"},
			d.TextLabel{MinSize: d.Size{Width: 460}, Text: "Выберите манифест JSON от издателя xsteer. Подпись, версия и SHA-256 установщика проверяются для обоих способов загрузки."},
			d.TextLabel{MinSize: d.Size{Width: 460}, Text: updateNotice()},
			row(button("Проверить обновления", func() { a.checkUpdates(false) }), d.CheckBox{AssignTo: &a.updateAuto, Text: "Автоматически проверять и загружать", OnClicked: func() {
				v := a.vault
				v.AutoUpdate = a.updateAuto.Checked()
				a.save(v)
				a.updateAuto.SetChecked(a.vault.AutoUpdate)
			}}),
			row(button("Через xdown", func() { a.update(true) }), button("Скачать по HTTPS", func() { a.update(false) }), d.HSpacer{}), d.VSpacer{}),
	}}
}

func (a *app) showAdvanced(open bool) {
	a.expanded = open
	_, ok := a.selected()
	a.welcome.SetVisible(!open && !ok)
	a.tabs.SetVisible(!open && ok)
	a.advanced.SetVisible(open)
	if open {
		a.expand.SetText("Назад")
		size := a.mw.Size()
		a.mw.SetSize(walk.Size{Width: max(size.Width, 735), Height: max(size.Height, 610)})
	} else {
		a.expand.SetText("Дополнительно…")
		if ok {
			size := a.mw.Size()
			a.mw.SetSize(walk.Size{Width: max(size.Width, 620), Height: max(size.Height, 485)})
			a.connect.SetFocus()
		} else {
			a.link.SetFocus()
		}
	}
	a.showProblem()
}

func startupError(message string, err error) {
	if walk.MsgBox(nil, "xsteer", message+"\n\nПодробнее?", walk.MsgBoxIconWarning|walk.MsgBoxYesNo) == walk.DlgCmdYes {
		walk.MsgBox(nil, "Подробнее", err.Error(), walk.MsgBoxIconInformation)
	}
}
func main() {
	if len(os.Args) > 1 && os.Args[1] == "--help" {
		fmt.Println("xsteer — профили, подключение и проверка сети. Для туннеля установите службу xsteer.")
		return
	}
	dir, e := os.UserConfigDir()
	if e != nil {
		startupError("Не удалось открыть приложение — проверьте установку", e)
		return
	}
	a := &app{first: true, store: desktop.UserStore(filepath.Join(dir, "xsteer", "profiles.dpapi"))}
	a.vault, e = a.store.Load()
	if e != nil {
		startupError("Не удалось открыть профили — войдите с исходной учётной записью Windows. Файл сохранён.", e)
		return
	}
	img, _, _ := image.Decode(bytes.NewReader(iconPNG))
	icon, _ := walk.NewIconFromImage(img)
	if e = a.window(icon); e != nil {
		startupError("Не удалось открыть приложение — проверьте установку", e)
		return
	}
	a.updateAuto.SetChecked(a.vault.AutoUpdate)
	a.login.SetChecked(loginEnabled())
	a.auto.SetChecked(a.vault.AutoConnect)
	a.autostart = a.vault.AutoConnect && len(a.vault.Profiles) > 0
	a.scope.CurrentIndexChanged().Attach(a.simpleMode)
	a.extra.CurrentIndexChanged().Attach(a.advancedMode)
	a.tabs.CurrentIndexChanged().Attach(func() {
		a.showProblem()
		if a.tabs.CurrentIndex() == 1 {
			a.refreshProcesses()
		}
	})
	a.profiles.CurrentIndexChanged().Attach(a.selectProfile)
	a.servers.box.CurrentIndexChanged().Attach(a.selectNode)
	a.transport.CurrentIndexChanged().Attach(a.selectNode)
	a.sni.CurrentIndexChanged().Attach(a.selectNode)
	a.setupTray(icon)
	a.refresh()
	a.showAdvanced(false)
	if len(a.vault.Profiles) == 0 {
		if text, err := walk.Clipboard().Text(); err == nil {
			if link := strings.TrimSpace(text); strings.HasPrefix(link, "xs2://") && len(link) <= invite.MaxLength {
				a.link.SetText(link)
			}
		}
		a.link.SetFocus()
	}
	a.mw.Closing().Attach(func(cancel *bool, reason walk.CloseReason) {
		if reason == walk.CloseReasonUser && a.tray != nil {
			*cancel = true
			a.mw.Hide()
		}
	})
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go func() {
		for ctx.Err() == nil {
			st, e := desktop.Call(ctx, desktop.Command{Action: "status"})
			if ctx.Err() != nil {
				return
			}
			a.mw.Synchronize(func() { a.display(st, e) })
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	}()
	defer a.servers.flags.dispose()
	a.mw.Run()
}

func (a *app) setupTray(icon *walk.Icon) {
	ni, e := walk.NewNotifyIcon(a.mw)
	if e != nil {
		return
	}
	ni.SetIcon(icon)
	ni.SetToolTip("xsteer")
	if ni.SetVisible(true) != nil {
		ni.Dispose()
		return
	}
	a.tray = ni
	show := func() { a.mw.Show(); a.mw.SetFocus() }
	ni.MouseDown().Attach(func(_, _ int, b walk.MouseButton) {
		if b == walk.LeftButton {
			show()
		}
	})
	add := func(name string, fn func()) *walk.Action {
		act := walk.NewAction()
		act.SetText(name)
		act.Triggered().Attach(fn)
		ni.ContextMenu().Actions().Add(act)
		return act
	}
	add("Открыть окно", show)
	a.trayConnect = add("Подключить", func() {
		if _, ok := a.selected(); !ok && !a.state.Active {
			show()
			return
		}
		if a.guest {
			show()
		}
		a.toggle()
	})
	if menu, err := walk.NewMenu(); err == nil {
		a.trayNodes = walk.NewMenuAction(menu)
		a.trayNodes.SetText("Нода")
		ni.ContextMenu().Actions().Add(a.trayNodes)
	}
	add("Снять защиту", a.unlock)
	add("Выйти из интерфейса", func() {
		if a.cancel != nil {
			a.cancel()
		}
		ni.Dispose()
		walk.App().Exit(0)
	})
}

func (a *app) nodeMenu(names []string, selected int) {
	if a.trayNodes == nil {
		return
	}
	list := a.trayNodes.Menu().Actions()
	list.Clear()
	for i, name := range names {
		act := walk.NewAction()
		act.SetText(strings.ReplaceAll(name, "&", "&&"))
		act.SetChecked(i == selected)
		act.Triggered().Attach(func() {
			if !a.state.Active && a.cancel == nil {
				a.servers.box.SetCurrentIndex(i)
			}
		})
		list.Add(act)
	}
}

func (a *app) display(st desktop.Status, err error) {
	old := a.state
	wasOnline := a.online
	a.online = err == nil
	if err == nil {
		a.state = st
		if len(st.Directory) > 0 && !bytes.Equal(st.Directory, old.Directory) {
			if p, ok := a.selected(); ok {
				if next, e := p.ApplyDirectory(st.Directory); e == nil && a.replace(next) {
					a.refresh()
				}
			}
		}
		if st.Credentials != nil && st.Active && (old.Credentials == nil || !bytes.Equal(old.Credentials.Chain, st.Credentials.Chain) || !bytes.Equal(old.Credentials.Nodes, st.Credentials.Nodes)) {
			if p, ok := a.selected(); ok {
				if next, e := p.UpdateCredentials(*st.Credentials); e == nil {
					a.replace(next)
				}
			}
		}
	}
	if old.Active && !a.state.Active {
		a.refresh()
	}
	word := "Отключено"
	line := ""
	p, ok := a.selected()
	if ok {
		line = "Сеть «" + p.Name + "»"
	}
	if err == nil && st.Error != "" {
		err = errors.New(st.Error)
	}
	a.serviceError = err
	if !a.online {
		word = "Служба недоступна"
	} else if st.Stopping {
		word = "Отключение…"
	} else if st.Active {
		word = "Подключение…"
		if st.Connected {
			word = "Подключено"
			if ok {
				line = "к сети «" + p.Name + "» · нода " + st.Endpoint
			} else {
				line = "Нода " + st.Endpoint
			}
			if st.Path.RTTUS > 0 {
				line += fmt.Sprintf(" · %d мс", max(1, (uint64(st.Path.RTTUS)+500)/1000))
			}
		} else if st.Error != "" {
			word = "Нет соединения"
		}
	} else if ok && p.AwaitingAddress {
		word = "Ожидаем одобрения"
	} else if a.guest {
		word = "Доступны загрузки"
	}
	a.title.SetText(word)
	a.serverTitle.Invalidate()
	a.summary.SetToolTipText(line)
	if letters := []rune(line); len(letters) > 60 {
		line = string(letters[:28]) + "…" + string(letters[len(letters)-28:])
	}
	a.summary.SetText(line)
	now := time.Now()
	down, up := desktop.Rates(old, st, now.Sub(a.lastSample))
	a.lastSample = now
	a.speeds.SetText("↓ Приём   " + down + "          ↑ Отправка   " + up)
	a.showProblem()
	if st.Active {
		a.routeState.SetText(fmt.Sprintf("%s · %s · MTU %d · %s %s", strings.ToUpper(st.Transport), st.Cipher, st.MTU, st.Path.Slowdown, st.Path.Reroute))
	} else {
		a.routeState.SetText("Сведения о маршруте появятся после подключения.")
	}
	if a.tray != nil {
		a.tray.SetToolTip("xsteer — " + word)
		if !a.first && a.online && (old.Connected != st.Connected || old.Active && !st.Active) {
			a.tray.ShowInfo("xsteer", word+"\n"+line)
		}
	}
	wasFirst := a.first
	a.first = false
	log := strings.Join(st.Log, "\r\n")
	if st.Error != "" {
		log += "\r\n" + st.Error
	}
	if a.online && log != a.log.Text() {
		a.log.SetText(log)
	}
	if wasFirst || old.Active != st.Active || old.Stopping != st.Stopping || wasOnline != a.online {
		a.buttons()
	}
	if a.vault.AutoUpdate && !a.autostart && a.cancel == nil && a.modern && time.Now().After(a.nextUpdate) {
		a.nextUpdate = time.Now().Add(24 * time.Hour)
		a.checkUpdates(true)
	}
	if a.autostart && a.online && a.cancel == nil {
		a.autostart = false
		if !st.Active {
			a.toggle()
		}
	}
}

func (a *app) buttons() {
	active, busy := a.state.Active, a.cancel != nil
	p, ok := a.selected()
	text := "Подключить"
	if active {
		text = "Отключить"
	} else if p.AwaitingAddress {
		text = "Проверить одобрение"
	} else if a.guest {
		text = "Открыть загрузки"
	}
	a.connect.SetText(text)
	enabled := !busy && !a.state.Stopping && (a.online || !active && (p.AwaitingAddress || a.guest))
	a.connect.SetEnabled(enabled && (active || ok))
	a.tabs.SetEnabled(!busy)
	a.advanced.SetEnabled(!busy)
	a.welcome.SetEnabled(!busy)
	a.expand.SetEnabled(!busy)
	a.profiles.SetEnabled(!active)
	a.scope.SetEnabled(!active)
	a.tunnelControls()
	a.servers.box.SetEnabled(ok && !active)
	a.receive.SetEnabled(ok && !active && a.modern)
	a.saveReceive.SetEnabled(ok && !active && a.modern)
	a.transport.SetEnabled(ok && !active && a.modern)
	a.sni.SetEnabled(ok && !active && a.sni.CurrentIndex() >= 0)
	a.stopJob.SetVisible(busy)
	if a.trayConnect != nil {
		a.trayConnect.SetText(text)
		a.trayConnect.SetEnabled(enabled || !ok && !busy)
	}
	if a.trayNodes != nil {
		a.trayNodes.SetEnabled(ok && !active && !busy)
	}
}
