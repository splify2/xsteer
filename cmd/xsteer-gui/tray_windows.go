package main

import (
	"strings"
	"unsafe"

	"github.com/lxn/win"
	"golang.org/x/sys/windows"
)

var appendMenu = windows.NewLazySystemDLL("user32.dll").NewProc("AppendMenuW")

func menuItem(m win.HMENU, flags, id uintptr, text string) {
	label := wide(strings.ReplaceAll(text, "&", "&&"))
	appendMenu.Call(uintptr(m), flags, id, uintptr(unsafe.Pointer(label)))
}

func (w *window) menu() {
	m := win.CreatePopupMenu()
	if m == 0 {
		return
	}
	defer win.DestroyMenu(m)
	a := &w.app
	s := a.snapshot()
	menuItem(m, 0, 1, "Открыть")
	label := map[string]string{"on": "Отключить", "wait": "Отменить", "off": "Подключить"}[s.Conn]
	if a.status.Active {
		label = "Отключить"
	}
	menuItem(m, 0, 2, label)
	locked := uintptr(win.MF_POPUP)
	if s.Conn != "off" || a.submitting {
		locked |= win.MF_GRAYED
	}
	if s.Profile != nil {
		nodes := win.CreatePopupMenu()
		for i, n := range s.Servers {
			var flags uintptr
			if n.ID == s.Server {
				flags = win.MF_CHECKED
			}
			menuItem(nodes, flags, uintptr(100+i), n.Name)
		}
		menuItem(m, locked, uintptr(nodes), "Сервер")
	}
	if len(a.vault.Profiles) > 1 || a.joining {
		profiles := win.CreatePopupMenu()
		for i, p := range a.vault.Profiles {
			var flags uintptr
			if i == a.vault.Current && !a.joining {
				flags = win.MF_CHECKED
			}
			menuItem(profiles, flags, uintptr(1000+i), p.Name)
		}
		menuItem(m, locked, uintptr(profiles), "Сеть")
	}
	menuItem(m, 0, 3, "Снять защиту…")
	menuItem(m, 0, 4, "Выход")
	var pt win.POINT
	win.GetCursorPos(&pt)
	win.SetForegroundWindow(w.hwnd)
	id := int(win.TrackPopupMenu(m, win.TPM_RETURNCMD|win.TPM_RIGHTBUTTON, pt.X, pt.Y, 0, w.hwnd, nil))
	win.PostMessage(w.hwnd, win.WM_NULL, 0, 0)
	switch {
	case id == 1:
		w.show()
	case id == 2:
		if !a.status.Active && (s.Profile == nil || s.Profile.Guest) {
			w.show()
			return
		}
		a.handle(action{Name: "connect"})
	case id == 3:
		a.unlock()
	case id == 4:
		w.exit()
	case id >= 100 && id < 100+len(s.Servers):
		a.handle(action{Name: "server", ID: s.Servers[id-100].ID})
	case id >= 1000:
		a.problem = a.switchProfile(id - 1000)
		w.show()
		w.scan()
	}
	if id != 0 && a.problem != nil {
		w.show()
	}
}
