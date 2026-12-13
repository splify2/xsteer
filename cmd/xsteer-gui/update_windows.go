package main

import (
	"os"
	"path/filepath"

	"github.com/splify2/xsteer/internal/desktop"
	"golang.org/x/sys/windows"
)

// На время повторной проверки и запуска исключаем запись и замену файла.
func (w *window) install(path string, m desktop.Package) error {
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
	if e = windows.ShellExecute(0, verb, name, nil, nil, windows.SW_SHOWNORMAL); e == nil {
		w.exit()
	}
	return e
}

func (a *app) unlock() {
	if !a.confirm("Остановить службу и снять защиту xsteer? Трафик сможет идти напрямую.") {
		return
	}
	exe, e := os.Executable()
	if e != nil {
		a.problem = e
		return
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	name, _ := windows.UTF16PtrFromString(filepath.Join(filepath.Dir(exe), "xsteer-service.exe"))
	args, _ := windows.UTF16PtrFromString("--unlock")
	if e = windows.ShellExecute(0, verb, name, args, nil, windows.SW_SHOWNORMAL); e != nil {
		a.problem = e
	}
}
