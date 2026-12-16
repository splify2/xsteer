package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/lxn/walk"
	"github.com/splify2/xsteer/internal/desktop"
	"golang.org/x/sys/windows"
)

func updateNotice() string {
	if UpdateKey == "" {
		return "В этой сборке ключ издателя ещё не задан. Установка обновлений заблокирована."
	}
	return "При запуске проверенного установщика Windows запросит права администратора."
}
func (a *app) update(viaHub bool) {
	if UpdateKey == "" {
		a.warn(errors.New(updateNotice()))
		return
	}
	if !a.offline() {
		return
	}
	p, ok := a.selected()
	if viaHub && (!ok || !a.modern) {
		a.warn(errors.New("для xdown нужен профиль провайдера"))
		return
	}
	file := a.file("Выберите подписанный манифест", "Манифест обновления|*.json")
	if file == "" {
		return
	}
	current, e := strconv.ParseUint(Build, 10, 64)
	if e != nil {
		a.warn(e)
		return
	}
	b, e := readSmall(file, 8192)
	if e != nil {
		a.warn(e)
		return
	}
	m, e := desktop.ParsePackage(b, UpdateKey, current)
	if e != nil {
		a.warn(e)
		return
	}
	dir, e := os.UserCacheDir()
	if e != nil {
		a.warn(e)
		return
	}
	a.job("Загрузка и проверка пакета…", func(ctx context.Context) (func(), error) {
		path, e := p.FetchUpdate(ctx, b, UpdateKey, current, filepath.Join(dir, "xsteer", "updates"), viaHub)
		return func() { a.offerInstall(path, m) }, e
	})
}
func (a *app) offerInstall(path string, m desktop.Package) {
	if a.state.Active {
		a.activity.SetText("Обновление готово. Отключите туннель и повторите проверку для установки.")
		return
	}

	if a.confirm(fmt.Sprintf("Подпись проверена. Закрыть xsteer и установить сборку %d?", m.Build)) {
		if err := install(path, m); err != nil {
			a.warn(err)
			return
		}
		if a.tray != nil {
			a.tray.Dispose()
		}
		walk.App().Exit(0)
	}
}

// На время повторной проверки и запуска исключаем запись и замену файла.
func install(path string, m desktop.Package) error {
	name, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return e
	}
	h, e := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	if e = m.Verify(f); e != nil {
		return e
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	return windows.ShellExecute(0, verb, name, nil, nil, windows.SW_SHOWNORMAL)
}

func (a *app) unlock() {
	if !a.confirm("Остановить службу и снять защиту xsteer? Трафик сможет идти напрямую.") {
		return
	}
	exe, e := os.Executable()
	if e != nil {
		a.warn(e)
		return
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	name, _ := windows.UTF16PtrFromString(filepath.Join(filepath.Dir(exe), "xsteer-service.exe"))
	args, _ := windows.UTF16PtrFromString("--unlock")
	if e = windows.ShellExecute(0, verb, name, args, nil, windows.SW_SHOWNORMAL); e != nil {
		a.warn(e)
	}
}
