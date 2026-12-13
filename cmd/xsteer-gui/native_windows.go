package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"unicode/utf16"
	"unsafe"

	"github.com/lxn/win"
	"github.com/splify2/xsteer/internal/appvpn"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const startupKey = `Software\Microsoft\Windows\CurrentVersion\Run`

func loginEnabled() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, startupKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	_, _, err = k.GetStringValue("xsteer")
	return err == nil
}

func (w *window) login(enabled bool) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, startupKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if !enabled {
		return k.DeleteValue("xsteer")
	}
	path, err := os.Executable()
	if err != nil {
		return err
	}
	return k.SetStringValue("xsteer", `"`+filepath.Clean(path)+`"`)
}

func (w *window) confirm(question string) bool {
	return win.MessageBox(w.hwnd, wide(question), wide("xsteer"), win.MB_YESNO|win.MB_ICONQUESTION) == win.IDYES
}

func (w *window) file(title, filter string, save bool) (string, error) {
	var buf [32768]uint16
	filters := utf16.Encode([]rune(strings.ReplaceAll(filter, "|", "\x00") + "\x00\x00"))
	dlg := win.OPENFILENAME{HwndOwner: w.hwnd, LpstrFilter: &filters[0], LpstrFile: &buf[0], NMaxFile: uint32(len(buf)), LpstrTitle: wide(title), Flags: win.OFN_EXPLORER | win.OFN_NOCHANGEDIR | win.OFN_PATHMUSTEXIST | win.OFN_HIDEREADONLY}
	dlg.LStructSize = uint32(unsafe.Sizeof(dlg))
	dialog := win.GetOpenFileName
	if save {
		dialog = win.GetSaveFileName
		copy(buf[:], utf16.Encode([]rune("download")))
	} else {
		dlg.Flags |= win.OFN_FILEMUSTEXIST
	}
	if !dialog(&dlg) {
		if code := win.CommDlgExtendedError(); code != 0 {
			return "", fmt.Errorf("выбор файла, код %d", code)
		}
		return "", nil
	}
	return windows.UTF16ToString(buf[:]), nil
}

func (w *window) copyLog(text string) error {
	fail := errors.New("не удалось скопировать журнал")
	data, err := windows.UTF16FromString(text)
	if err != nil {
		return err
	}
	if !win.OpenClipboard(w.hwnd) {
		return fail
	}
	defer win.CloseClipboard()
	h := win.GlobalAlloc(win.GMEM_MOVEABLE, uintptr(len(data)*2))
	if h == 0 {
		return fail
	}
	p := win.GlobalLock(h)
	if p == nil {
		win.GlobalFree(h)
		return fail
	}
	copy(unsafe.Slice((*uint16)(p), len(data)), data)
	win.GlobalUnlock(h)
	if !win.EmptyClipboard() || win.SetClipboardData(win.CF_UNICODETEXT, win.HANDLE(h)) == 0 {
		win.GlobalFree(h)
		return fail
	}
	return nil
}

// Снимок процессов и извлечение иконок могут задерживаться в Shell.
// Публикуем весь список сразу, повторно используем уже закодированные PNG.
func (w *window) scan() {
	p, ok := w.app.selected()
	if !ok {
		return
	}
	if w.scanning {
		w.scanAgain = true
		return
	}
	w.scanning = true
	extra := append(slices.Clone(w.app.added), p.Policy.Apps...)
	prev := w.app.running
	index := w.app.vault.Current
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if win.CoInitializeEx(nil, windows.COINIT_APARTMENTTHREADED) >= 0 {
			defer win.CoUninitialize()
		}
		sys, _ := windows.GetWindowsDirectory()
		prefix := strings.ToLower(sys) + `\`
		processes, err := appvpn.Processes()
		out := make(map[string]program)
		add := func(path string) {
			key := strings.ToLower(path)
			if _, exists := out[key]; exists || !appvpn.ValidEXE(path, false) {
				return
			}
			item := prev[key]
			if item.Path == "" {
				name := appvpn.Name(path)
				item = program{Path: path, Name: name[:len(name)-4], Icon: exeIcon(path), System: strings.HasPrefix(key, prefix)}
			}
			out[key] = item
		}
		for _, s := range extra {
			add(s)
		}
		for _, p := range processes {
			add(p.Path)
		}
		w.post(func() {
			w.scanning = false
			if err == nil && index == w.app.vault.Current {
				w.app.running = out
			} else if err != nil && w.app.running == nil {
				w.app.problem = err
			}
			if w.scanAgain {
				w.scanAgain = false
				w.scan()
			}
		})
	}()
}

func exeIcon(path string) string {
	var info win.SHFILEINFO
	if win.SHGetFileInfo(wide(path), 0, &info, uint32(unsafe.Sizeof(info)), win.SHGFI_ICON) == 0 || info.HIcon == 0 {
		return ""
	}
	defer win.DestroyIcon(info.HIcon)
	dc := win.CreateCompatibleDC(0)
	if dc == 0 {
		return ""
	}
	defer win.DeleteDC(dc)
	const size = 32
	header := win.BITMAPINFOHEADER{BiWidth: size, BiHeight: -size, BiPlanes: 1, BiBitCount: 32}
	header.BiSize = uint32(unsafe.Sizeof(header))
	var ptr unsafe.Pointer
	bmp := win.CreateDIBSection(dc, &header, win.DIB_RGB_COLORS, &ptr, 0, 0)
	if bmp == 0 {
		return ""
	}
	defer win.DeleteObject(win.HGDIOBJ(bmp))
	old := win.SelectObject(dc, win.HGDIOBJ(bmp))
	defer win.SelectObject(dc, old)
	pix := unsafe.Slice((*byte)(ptr), 4*size*size)
	clear(pix)
	if !win.DrawIconEx(dc, 0, 0, info.HIcon, size, size, 0, 0, win.DI_NORMAL) {
		return ""
	}
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	alpha := false
	for i := 0; i < len(pix); i += 4 {
		img.Pix[i], img.Pix[i+1], img.Pix[i+2], img.Pix[i+3] = pix[i+2], pix[i+1], pix[i], pix[i+3]
		alpha = alpha || pix[i+3] != 0
	}
	if !alpha && win.DrawIconEx(dc, 0, 0, info.HIcon, size, size, 0, 0, win.DI_MASK) {
		for i := 0; i < len(pix); i += 4 {
			img.Pix[i+3] = 255 - pix[i]
		}
	}
	var buf bytes.Buffer
	if png.Encode(&buf, img) != nil {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
}
