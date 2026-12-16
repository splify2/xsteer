// Окно работает от имени пользователя. Только служба управляет Wintun.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/lxn/win"
	"github.com/splify2/xsteer/internal/desktop"
	"github.com/wailsapp/go-webview2/webviewloader"
	"golang.org/x/sys/windows"
)

//go:generate go run github.com/akavel/rsrc@v0.10.2 -arch amd64 -manifest xsteer-gui.exe.manifest -ico xsteer.ico -o rsrc_windows_amd64.syso
//go:generate go run github.com/akavel/rsrc@v0.10.2 -arch arm64 -manifest xsteer-gui.exe.manifest -ico xsteer.ico -o rsrc_windows_arm64.syso

const (
	runtimeURL = "https://developer.microsoft.com/microsoft-edge/webview2/#download"
	wmWork     = win.WM_APP + 1
	wmTray     = win.WM_APP + 2
)

var moveMemory = windows.NewLazySystemDLL("kernel32.dll").NewProc("RtlMoveMemory")

type window struct {
	browser
	app                           app
	hwnd                          win.HWND
	tray                          win.NOTIFYICONDATA
	taskbar                       uint32
	inTray, startedOnce, scanning bool
	fatal                         error
	mu                            sync.Mutex
	tasks                         []func()
}

func wide(s string) *uint16 {
	p, _ := windows.UTF16PtrFromString(strings.ReplaceAll(s, "\x00", ""))
	return p
}

func runtimeMessage(err error) {
	message := "Для xsteer нужен Microsoft Edge WebView2 Runtime. Установите или восстановите Evergreen Runtime и запустите xsteer ещё раз."
	if err != nil {
		message += "\n\n" + err.Error()
	}
	message += "\n\nОткрыть страницу установки?\n" + runtimeURL
	if win.MessageBox(0, wide(message), wide("xsteer"), win.MB_YESNO|win.MB_ICONWARNING) == win.IDYES {
		_ = windows.ShellExecute(0, wide("open"), wide(runtimeURL), nil, nil, windows.SW_SHOWNORMAL)
	}
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--help" {
		fmt.Println("xsteer — профили и подключение к сети. Для окна нужен WebView2 Runtime, для туннеля — служба xsteer.")
		return
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if win.CoInitializeEx(nil, windows.COINIT_APARTMENTTHREADED) < 0 {
		runtimeMessage(errors.New("не удалось инициализировать COM"))
		return
	}
	defer win.CoUninitialize()
	if version, err := webviewloader.GetAvailableCoreWebView2BrowserVersionString(""); err != nil || version == "" {
		runtimeMessage(err)
		return
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		win.MessageBox(0, wide(err.Error()), wide("xsteer"), win.MB_ICONERROR)
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := new(window)
	w.app = app{platform: w, ctx: ctx, call: desktop.Call, store: desktop.UserStore(filepath.Join(dir, "xsteer", "profiles.dpapi"))}
	if err = w.app.init(); err != nil {
		win.MessageBox(0, wide("Не удалось открыть профили. Войдите с исходной учётной записью Windows. Файл сохранён.\n\n"+err.Error()), wide("xsteer"), win.MB_ICONERROR)
		return
	}
	w.app.view.Options.Autostart = loginEnabled()
	if err = w.run(); err != nil {
		runtimeMessage(err)
	}
}

func (w *window) run() error {
	dir, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	inst := win.GetModuleHandle(nil)
	icon := win.LoadIcon(inst, win.MAKEINTRESOURCE(2))
	wc := win.WNDCLASSEX{HInstance: inst, HIcon: icon, HIconSm: icon, HCursor: win.LoadCursor(0, win.MAKEINTRESOURCE(win.IDC_ARROW)), LpfnWndProc: windows.NewCallback(w.proc), LpszClassName: wide("xsteer.WebView2")}
	wc.CbSize = uint32(unsafe.Sizeof(wc))
	if win.RegisterClassEx(&wc) == 0 {
		return errors.New("не удалось зарегистрировать окно xsteer")
	}
	w.hwnd = win.CreateWindowEx(0, wc.LpszClassName, wide("xsteer"), win.WS_OVERLAPPEDWINDOW|win.WS_CLIPCHILDREN, win.CW_USEDEFAULT, win.CW_USEDEFAULT, 960, 720, 0, 0, inst, nil)
	if w.hwnd == 0 {
		return errors.New("не удалось создать окно xsteer")
	}
	defer win.DestroyWindow(w.hwnd)
	defer w.browser.close()
	size := clientSize(w.hwnd, 960, 720)
	win.SetWindowPos(w.hwnd, 0, 0, 0, size.X, size.Y, win.SWP_NOMOVE|win.SWP_NOZORDER)
	w.taskbar = win.RegisterWindowMessage(wide("TaskbarCreated"))
	w.tray = win.NOTIFYICONDATA{HWnd: w.hwnd, HIcon: icon, UID: 1, UFlags: win.NIF_ICON | win.NIF_TIP | win.NIF_MESSAGE, UCallbackMessage: wmTray}
	w.tray.CbSize = uint32(unsafe.Sizeof(w.tray))
	copy(w.tray.SzTip[:], []uint16{'x', 's', 't', 'e', 'e', 'r'})
	if err = webviewloader.CreateCoreWebView2EnvironmentWithOptions(w, webviewloader.WithUserDataFolder(filepath.Join(dir, "xsteer", "WebView2"))); err != nil {
		return err
	}
	win.SetTimer(w.hwnd, 4, 30000, 0)
	var msg win.MSG
	for win.GetMessage(&msg, 0, 0, 0) > 0 {
		win.TranslateMessage(&msg)
		win.DispatchMessage(&msg)
	}
	if w.inTray {
		win.Shell_NotifyIcon(win.NIM_DELETE, &w.tray)
	}
	return w.fatal
}

func clientSize(hwnd win.HWND, width, height int32) win.POINT {
	dpi := int32(win.GetDpiForWindow(hwnd))
	var r, c win.RECT
	win.GetWindowRect(hwnd, &r)
	win.GetClientRect(hwnd, &c)
	return win.POINT{X: width*dpi/96 + r.Right - r.Left - c.Right, Y: height*dpi/96 + r.Bottom - r.Top - c.Bottom}
}

func (w *window) started() {
	if w.startedOnce {
		return
	}
	w.startedOnce = true
	win.KillTimer(w.hwnd, 4)
	w.inTray = win.Shell_NotifyIcon(win.NIM_ADD, &w.tray)
	win.SetTimer(w.hwnd, 1, 50, 0)
	win.SetTimer(w.hwnd, 2, 500, 0)
	win.SetTimer(w.hwnd, 3, 10000, 0)
	w.app.poll()
	w.scan()
	w.send()
	w.show()
}

func (w *window) post(fn func()) {
	w.mu.Lock()
	w.tasks = append(w.tasks, fn)
	wake := len(w.tasks) == 1
	w.mu.Unlock()
	if wake {
		win.PostMessage(w.hwnd, wmWork, 0, 0)
	}
}

func (w *window) send() {
	now := time.Now()
	if w.ready && w.dirty && !now.Before(w.next) {
		if err := w.flush(now, w.app.snapshot(), w.web.postJSON); err != nil {
			w.fail(err)
		}
	}
}
func (w *window) fail(err error) {
	if w.fatal == nil {
		w.fatal = err
		w.exit()
	}
}
func (w *window) exit() { win.PostQuitMessage(0) }
func (w *window) show() {
	if win.IsIconic(w.hwnd) {
		win.ShowWindow(w.hwnd, win.SW_RESTORE)
	} else {
		win.ShowWindow(w.hwnd, win.SW_SHOW)
	}
	w.visible(true)
	win.SetForegroundWindow(w.hwnd)
	if w.controller != nil {
		_ = w.controller.call(moveFocus, 0)
	}
}

func (w *window) proc(hwnd win.HWND, msg uint32, wp, lp uintptr) uintptr {
	switch msg {
	case wmWork:
		w.mu.Lock()
		work := w.tasks
		w.tasks = nil
		w.mu.Unlock()
		for _, fn := range work {
			fn()
		}
		w.dirty = true
		w.send()
	case win.WM_TIMER:
		switch wp {
		case 1:
			w.send()
		case 2:
			w.app.poll()
		case 3:
			w.scan()
		case 4:
			if !w.startedOnce {
				w.fail(errors.New("истекло время запуска WebView2"))
			}
		}
	case win.WM_GETMINMAXINFO:
		if w.hwnd == 0 {
			break
		}
		size := clientSize(hwnd, 420, 560)
		moveMemory.Call(lp+unsafe.Offsetof(win.MINMAXINFO{}.PtMinTrackSize), uintptr(unsafe.Pointer(&size)), unsafe.Sizeof(size))
		return 0
	case win.WM_DPICHANGED:
		var r win.RECT
		moveMemory.Call(uintptr(unsafe.Pointer(&r)), lp, unsafe.Sizeof(r))
		win.SetWindowPos(hwnd, 0, r.Left, r.Top, r.Right-r.Left, r.Bottom-r.Top, win.SWP_NOZORDER)
		return 0
	case win.WM_SIZE:
		w.resize()
		w.visible(!win.IsIconic(hwnd))
	case win.WM_MOVE:
		if w.controller != nil {
			_ = w.controller.call(notifyPositionChanged)
		}
	case win.WM_SETFOCUS:
		if w.controller != nil {
			_ = w.controller.call(moveFocus, 0)
		}
	case win.WM_CLOSE:
		if w.inTray {
			w.visible(false)
			win.ShowWindow(hwnd, win.SW_HIDE)
		} else {
			w.exit()
		}
		return 0
	case win.WM_DESTROY:
		w.exit()
	case wmTray:
		switch lp {
		case win.WM_LBUTTONUP:
			w.show()
		case win.WM_RBUTTONUP:
			w.menu()
			w.dirty = true
		}
	case w.taskbar:
		if w.startedOnce && w.taskbar != 0 {
			w.inTray = win.Shell_NotifyIcon(win.NIM_ADD, &w.tray)
			if !w.inTray {
				w.show()
			}
		}
	}
	return win.DefWindowProc(hwnd, msg, wp, lp)
}
