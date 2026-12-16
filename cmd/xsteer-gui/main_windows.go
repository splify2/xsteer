// Окно работает от имени пользователя. Только служба управляет Wintun.
package main

import (
	"bytes"
	"context"
	_ "embed"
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
	servers                                               serverList
	serverTitle                                           *walk.CustomWidget
	latencies                                             map[string]time.Duration
	mw                                                    *walk.MainWindow
	tray                                                  *walk.NotifyIcon
	tabs                                                  *walk.TabWidget
	title, summary, detail, routeState, activity          *walk.Label
	connect, stopJob                                      *walk.PushButton
	profiles, transport, sni                              *walk.ComboBox
	link, root, label, key, routes, host, hash, invitePIN *walk.LineEdit
	children, kill, auto, login, doh                      *walk.CheckBox
	scope, running                                        *walk.ComboBox
	apps                                                  *walk.ListBox
	hint                                                  *walk.TextLabel
	addExe, fromFile, refreshExe, removeExe               *walk.PushButton
	paths, processPaths                                   []string
	info, results, log                                    lines
	store                                                 desktop.Store
	vault                                                 desktop.Vault
	report                                                desktop.Report
	state                                                 desktop.Status
	changing, online, first, autostart, modern            bool
	cancel                                                context.CancelFunc
}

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
func output(to *lines) d.Widget {
	return d.ListBox{AssignTo: &to.view, StretchFactor: 1, Font: d.Font{Family: "Consolas", PointSize: 10}, ToolTipText: "Двойной щелчок копирует весь текст", OnItemActivated: func() { walk.Clipboard().SetText(to.text) }}
}

func (a *app) window(icon *walk.Icon) error {
	return (d.MainWindow{
		AssignTo: &a.mw, Title: "xsteer", Icon: icon,
		Font:    d.Font{Family: "Segoe UI", PointSize: 10},
		MinSize: d.Size{Width: 740, Height: 555}, Size: d.Size{Width: 825, Height: 635},
		Layout: d.VBox{Spacing: 12, Margins: d.Margins{Left: 21, Right: 21, Top: 16, Bottom: 12}},
		Children: []d.Widget{
			row(d.Label{AssignTo: &a.title, Text: "xsteer", Font: d.Font{Family: "Segoe UI", PointSize: 21, Bold: true}},
				d.CustomWidget{AssignTo: &a.serverTitle, PaintPixels: a.drawServer, InvalidatesOnResize: true, StretchFactor: 1, MinSize: d.Size{Height: 42}},
				d.PushButton{AssignTo: &a.connect, Text: "Подключить", MinSize: d.Size{Width: 170, Height: 43}, OnClicked: a.toggle}),
			d.Label{AssignTo: &a.summary, Text: "Проверяем службу…"},
			d.TabWidget{AssignTo: &a.tabs, StretchFactor: 1, Pages: []d.TabPage{
				page("Подключение",
					head("Сеть и сервер"),
					row(label("Профиль"), d.ComboBox{AssignTo: &a.profiles, StretchFactor: 5}, button("Добавить", func() { a.tabs.SetCurrentIndex(1) }), button("Удалить", a.remove)),
					row(label("Сервер"), d.ListBox{AssignTo: &a.servers.box, ItemStyler: &a.servers, Model: []string{}, StretchFactor: 5, MinSize: d.Size{Height: 92}}, button("Задержка", a.measureServers)),
					row(label("Транспорт"), d.ComboBox{AssignTo: &a.transport, Model: []string{"Авто · QUIC, затем TCP", "TCP", "QUIC"}}, label("SNI"), d.ComboBox{AssignTo: &a.sni, StretchFactor: 2}),
					d.Label{AssignTo: &a.detail, Text: "Добавьте профиль в разделе «Доступ»."},
					d.Label{AssignTo: &a.routeState, Text: "Замедление и перестроение маршрута — нет данных"},
					row(d.CheckBox{AssignTo: &a.login, Text: "Открывать xsteer при входе в Windows", OnClicked: a.onLogin}, d.HSpacer{}, button("Снять защиту", a.unlock)),
					row(d.CheckBox{AssignTo: &a.auto, Text: "Подключать выбранный профиль при запуске", OnClicked: a.onAuto}, d.HSpacer{})),
				page("Доступ",
					head("Добавить сеть"),
					row(label("Имя"), d.LineEdit{AssignTo: &a.label, MaxLength: 48, CueBanner: "Можно оставить пустым"}),
					row(label("Ссылка"), d.LineEdit{AssignTo: &a.link, MaxLength: invite.MaxLength, PasswordMode: true, CueBanner: "xs2://2/… или старая ссылка"}, button("Добавить", a.importLink), button("Файл или QR", a.importFile)),
					row(label("PIN ссылки"), d.LineEdit{AssignTo: &a.invitePIN, MaxLength: 128, PasswordMode: true, CueBanner: "Если передан отдельно"}),
					row(label("Корень CA"), d.LineEdit{AssignTo: &a.root, MaxLength: 90, CueBanner: "Публичный ключ в base64 для сверки или импорта"}, button("Из файла", a.importRoot)),
					head("Устройство выбранного профиля"),
					row(label("Открытый ключ"), d.LineEdit{AssignTo: &a.key, ReadOnly: true}, button("Копировать", func() { walk.Clipboard().SetText(a.key.Text()) })),
					output(&a.info),
					row(button("Регистрация / продление", a.enroll), button("Получить отзывы", a.revokeList), button("Заблокировать здесь", a.revoke), d.HSpacer{})),
				a.tunnelPage(),
				page("Проверка",
					row(label("Имя для xdns"), d.LineEdit{AssignTo: &a.host, Text: "example.com", MaxLength: 253}),
					row(label("Объект xdown"), d.LineEdit{AssignTo: &a.hash, CueBanner: "SHA-256 тестовой публикации, иначе загрузка пропускается", MaxLength: 64}),
					d.TextLabel{MinSize: d.Size{Width: 580}, Text: "Проверка занимает слот туннеля. Для xlossless нужен эхо-сервер у провайдера. xlink может создать заявку. Отчёт содержит адреса нод и отпечатки сертификатов."},
					output(&a.results),
					row(button("Проверить все ноды", a.check), d.HSpacer{}, button("Сохранить JSON", func() { a.export(true) }), button("Сохранить текст", func() { a.export(false) }))),
				page("Журнал", output(&a.log), row(d.HSpacer{}, button("Сохранить журнал", func() { a.saveFile("xsteer.log", []byte(a.log.Text())) }))),
				page("О программе", head("xsteer · сборка "+Build),
					d.TextLabel{MinSize: d.Size{Width: 580}, Text: "Флаги Twemoji © Twitter, Inc. и другие авторы, CC BY 4.0. Для Windows флаги преобразованы в PNG из Twemoji Country Flags, country-flag-emoji-polyfill 0.1.10, код © TalkJS, MIT."},
					d.TextLabel{MinSize: d.Size{Width: 580}, Text: "https://github.com/twitter/twemoji · https://creativecommons.org/licenses/by/4.0/"},
					head("Обновление"),
					d.TextLabel{MinSize: d.Size{Width: 580}, Text: "Выберите манифест JSON от издателя xsteer. Подпись, версия и SHA-256 установщика проверяются для обоих способов загрузки."},
					d.TextLabel{MinSize: d.Size{Width: 580}, Text: updateNotice()},
					row(button("Через xdown", func() { a.update(true) }), button("Скачать по HTTPS", func() { a.update(false) }), d.HSpacer{}), d.VSpacer{}),
			}},
			row(d.Label{AssignTo: &a.activity, Text: "Готово", StretchFactor: 1}, d.HSpacer{}, d.PushButton{AssignTo: &a.stopJob, Text: "Отменить", Enabled: false, OnClicked: func() {
				if a.cancel != nil {
					a.cancel()
				}
			}}),
		},
	}).Create()
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--help" {
		fmt.Println("xsteer — профили, подключение и проверка сети. Для туннеля установите службу xsteer.")
		return
	}
	dir, e := os.UserConfigDir()
	if e != nil {
		walk.MsgBox(nil, "xsteer", e.Error(), walk.MsgBoxIconError)
		return
	}
	a := &app{first: true, store: desktop.UserStore(filepath.Join(dir, "xsteer", "profiles.dpapi"))}
	a.vault, e = a.store.Load()
	if e != nil {
		walk.MsgBox(nil, "xsteer", "Не удалось расшифровать профили. Файл сохранён без изменений.\n"+e.Error(), walk.MsgBoxIconError)
		return
	}
	img, _, _ := image.Decode(bytes.NewReader(iconPNG))
	icon, _ := walk.NewIconFromImage(img)
	if e = a.window(icon); e != nil {
		walk.MsgBox(nil, "xsteer", e.Error(), walk.MsgBoxIconError)
		return
	}
	a.login.SetChecked(loginEnabled())
	a.auto.SetChecked(a.vault.AutoConnect)
	a.autostart = a.vault.AutoConnect && len(a.vault.Profiles) > 0
	a.scope.CurrentIndexChanged().Attach(a.modeChanged)
	a.profiles.CurrentIndexChanged().Attach(a.selectProfile)
	a.servers.box.CurrentIndexChanged().Attach(a.selectNode)
	a.transport.CurrentIndexChanged().Attach(a.selectNode)
	a.sni.CurrentIndexChanged().Attach(a.selectNode)
	a.refresh()
	if len(a.vault.Profiles) == 0 {
		a.tabs.SetCurrentIndex(1)
	}
	a.setupTray(icon)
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
	add := func(name string, fn func()) {
		act := walk.NewAction()
		act.SetText(name)
		act.Triggered().Attach(fn)
		ni.ContextMenu().Actions().Add(act)
	}
	add("Показать", show)
	add("Снять защиту", a.unlock)
	add("Подключить / отключить", a.toggle)
	add("Выйти из интерфейса", func() {
		if a.cancel != nil {
			a.cancel()
		}
		ni.Dispose()
		walk.App().Exit(0)
	})
}

func (a *app) display(st desktop.Status, err error) {
	old := a.state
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
	}
	word := "Отключено"
	color := walk.RGB(70, 80, 98)
	line := "Добавьте профиль или выберите существующий"
	if p, ok := a.selected(); ok {
		line = p.Name + "   ·   " + p.Nodes[p.Selected].Endpoint
	}
	if err != nil {
		word = "Служба недоступна"
		line = err.Error()
	} else if st.Active {
		line = st.DisplayName
		if line == "" {
			line = st.Endpoint
		}
		word = "Подключение…"
		if st.Connected {
			word = "Подключено ·"
			color = walk.RGB(23, 123, 93)
			line = fmt.Sprintf("%s   ·   %s   ·   MTU %d   ·   ↓ %.2f   ↑ %.2f МиБ", strings.ToUpper(st.Transport), st.Cipher, st.MTU, float64(st.Received)/(1<<20), float64(st.Sent)/(1<<20))
		} else if st.Error != "" {
			word = "Сбой туннеля"
			line = st.Error
		} else if st.Stopping {
			word = "Отключение…"
		}
	} else if st.Error != "" {
		line = st.Error
	}
	a.title.SetText(word)
	a.title.SetTextColor(color)
	a.serverTitle.Invalidate()
	if st.Connected && err == nil {
		name := st.DisplayName
		if name == "" {
			name = st.Endpoint
		}
		a.serverTitle.SetToolTipText(name)
		word += " " + name
	} else {
		a.serverTitle.SetToolTipText("")
	}
	a.summary.SetText(line)
	if st.Path.Slowdown != "" || st.Path.Reroute != "" {
		a.routeState.SetText("Замедление — " + st.Path.Slowdown + "   ·   Маршрут — " + st.Path.Reroute)
	} else {
		a.routeState.SetText("Замедление и перестроение маршрута — нет данных")
	}
	if a.tray != nil {
		a.tray.SetToolTip("xsteer — " + word)
		if !a.first && err == nil && (old.Connected != st.Connected || old.Active && !st.Active) {
			a.tray.ShowInfo("xsteer", word+"\n"+line)
		}
	}
	a.first = false
	log := strings.Join(st.Log, "\r\n")
	if st.Error != "" {
		log += "\r\n" + st.Error
	}
	if err == nil && log != a.log.Text() {
		a.log.SetText(log)
	}
	a.buttons()
	if a.autostart && a.online && a.cancel == nil {
		a.autostart = false
		if !st.Active {
			a.toggle()
		}
	}
}

func (a *app) buttons() {
	active := a.state.Active
	if active {
		a.connect.SetText("Отключить")
	} else {
		a.connect.SetText("Подключить")
	}
	_, ok := a.selected()
	a.connect.SetEnabled(a.online && !a.state.Stopping && a.cancel == nil && (active || ok))
	a.tabs.SetEnabled(a.cancel == nil)
	a.profiles.SetEnabled(!active)
	a.scope.SetEnabled(!active)
	a.tunnelControls()
	a.servers.box.SetEnabled(ok && !active)
	a.transport.SetEnabled(ok && !active && a.modern)
	a.sni.SetEnabled(ok && !active && a.sni.CurrentIndex() >= 0)
	a.stopJob.SetEnabled(a.cancel != nil)
}
