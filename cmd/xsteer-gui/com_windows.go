package main

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Индексы базовых интерфейсов WebView2.idl с учётом трёх методов
// IUnknown. Используем только методы с целочисленными аргументами и
// указателями. Для RECT учитываем соглашение вызовов каждой архитектуры.
const (
	// ICoreWebView2Environment
	createController          = 3
	createWebResourceResponse = 4
	// ICoreWebView2Controller
	putIsVisible          = 4
	putBounds             = 6
	moveFocus             = 12
	notifyPositionChanged = 23
	closeController       = 24
	getCoreWebView2       = 25
	// ICoreWebView2
	getSettings                   = 3
	getSource                     = 4
	navigate                      = 5
	addNavigationStarting         = 7
	addNavigationCompleted        = 15
	postWebMessageAsJSON          = 32
	addWebMessageReceived         = 34
	addNewWindowRequested         = 44
	addWebResourceRequested       = 55
	addWebResourceRequestedFilter = 57
	// ICoreWebView2Settings
	putStatusBar    = 10
	putDevTools     = 12
	putContextMenus = 14
	putHostObjects  = 16
	putZoomControl  = 18
	// ICoreWebView2WebMessageReceivedEventArgs
	getMessageSource    = 3
	getWebMessageAsJSON = 4
	// ICoreWebView2WebResourceRequestedEventArgs и ICoreWebView2WebResourceRequest
	getRequest  = 3
	putResponse = 5
	getURI      = 3
	getMethod   = 5
	// Навигация и новые окна
	putCancel    = 8
	getIsSuccess = 3
	putHandled   = 6
)

type comPtr struct{ vtbl *[61]uintptr }
type controller struct{ comPtr }
type messageArgs struct{ comPtr }
type resourceArgs struct{ comPtr }
type startingArgs struct{ comPtr }
type completedArgs struct{ comPtr }
type newWindowArgs struct{ comPtr }

//go:uintptrescapes
func (p *comPtr) call(slot int, args ...uintptr) error {
	hr, _, _ := syscall.SyscallN(p.vtbl[slot], append([]uintptr{uintptr(unsafe.Pointer(p))}, args...)...)
	if int32(hr) < 0 {
		return fmt.Errorf("WebView2, метод %d, HRESULT 0x%08x", slot, uint32(hr))
	}
	return nil
}

func (p *comPtr) release() { _ = p.call(2) }
func (p *comPtr) get(slot int) (*comPtr, error) {
	var obj *comPtr
	err := p.call(slot, uintptr(unsafe.Pointer(&obj)))
	if err == nil && obj == nil {
		err = fmt.Errorf("WebView2, метод %d не вернул объект", slot)
	}
	return obj, err
}

func (p *comPtr) text(slot int) (string, error) {
	var ptr *uint16
	if err := p.call(slot, uintptr(unsafe.Pointer(&ptr))); err != nil {
		return "", err
	}
	defer windows.CoTaskMemFree(unsafe.Pointer(ptr))
	return windows.UTF16PtrToString(ptr), nil
}

func (p *comPtr) postJSON(raw string) error {
	return p.call(postWebMessageAsJSON, uintptr(unsafe.Pointer(wide(raw))))
}
