package main

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"github.com/lxn/win"
	"github.com/wailsapp/go-webview2/pkg/combridge"
	"github.com/wailsapp/go-webview2/webviewloader"
	"golang.org/x/sys/windows"
)

// Каждый интерфейс обработчика WebView2 состоит из IUnknown и Invoke.
// combridge владеет таблицей методов и сохраняет ссылку на Go до Release.
// У обработчика создания первый аргумент HRESULT, у остальных — отправитель.
type handler[T any] func(uintptr, *T)

func register[T any](iid string) {
	combridge.RegisterVTable[combridge.IUnknown, handler[T]](iid, func(this, first uintptr, arg *T) uintptr {
		combridge.Resolve[handler[T]](this)(first, arg)
		return 0
	})
}

func init() {
	register[controller]("{6C4819F3-C9B7-4260-8127-C9F5BDE7F68C}")
	register[messageArgs]("{57213F19-00E6-49FA-8E07-898EA01ECBD2}")
	register[resourceArgs]("{AB00B74C-15F1-4646-80E8-E76341D25D71}")
	register[startingArgs]("{9ADBE429-F36D-432B-9DDC-F8881FBD76E3}")
	register[completedArgs]("{D33A35BF-1C49-4F98-93AB-006E0533FE1C}")
	register[newWindowArgs]("{D4C185FE-C81C-4989-97AF-2D3FA7AB5651}")
}

type browser struct {
	env        *comPtr
	controller *controller
	web        *comPtr
	ready      bool
	outbox
}

func (b *browser) close() {
	b.ready = false
	if b.controller != nil {
		_ = b.controller.call(closeController)
	}
	if b.web != nil {
		b.web.release()
		b.web = nil
	}
	if b.controller != nil {
		b.controller.release()
		b.controller = nil
	}
	if b.env != nil {
		b.env.release()
		b.env = nil
	}
}

func listen[T any](web *comPtr, method int, fn handler[T]) error {
	h := combridge.New(fn)
	defer h.Close()
	var token int64
	return web.call(method, h.Ref(), uintptr(unsafe.Pointer(&token)))
}

func (w *window) EnvironmentCompleted(code webviewloader.HRESULT, env *webviewloader.ICoreWebView2Environment) webviewloader.HRESULT {
	if code < 0 || env == nil {
		w.fail(fmt.Errorf("среда WebView2, код 0x%08x", uint32(code)))
		return 0
	}
	env.AddRef()
	w.env = (*comPtr)(unsafe.Pointer(env))
	h := combridge.New(handler[controller](w.controllerCreated))
	defer h.Close()
	if err := w.env.call(createController, uintptr(w.hwnd), h.Ref()); err != nil {
		w.fail(err)
	}
	return 0
}

func (w *window) controllerCreated(code uintptr, c *controller) {
	if int32(code) < 0 || c == nil {
		w.fail(fmt.Errorf("контроллер WebView2, код 0x%08x", uint32(code)))
		return
	}
	_ = c.call(1)
	w.controller = c
	if err := w.navigate(); err != nil {
		w.fail(err)
	}
}

func (w *window) navigate() error {
	web, err := w.controller.get(getCoreWebView2)
	if err != nil {
		return err
	}
	w.web = web
	settings, err := web.get(getSettings)
	if err != nil {
		return err
	}
	defer settings.release()
	for _, slot := range []int{putStatusBar, putDevTools, putContextMenus, putHostObjects, putZoomControl} {
		if err = settings.call(slot, 0); err != nil {
			return err
		}
	}
	if err = web.call(addWebResourceRequestedFilter, uintptr(unsafe.Pointer(wide("*"))), 0); err != nil {
		return err
	}
	if err = listen(web, addWebResourceRequested, w.requested); err != nil {
		return err
	}
	if err = listen(web, addWebMessageReceived, w.received); err != nil {
		return err
	}
	if err = listen(web, addNavigationStarting, w.starting); err != nil {
		return err
	}
	if err = listen(web, addNavigationCompleted, w.completed); err != nil {
		return err
	}
	if err = listen(web, addNewWindowRequested, func(_ uintptr, a *newWindowArgs) {
		_ = a.call(putHandled, 1)
	}); err != nil {
		return err
	}
	w.resize()
	return web.call(navigate, uintptr(unsafe.Pointer(wide(pageURL))))
}

func (w *window) starting(_ uintptr, args *startingArgs) {
	uri, err := args.text(getURI)
	if err != nil || uri != pageURL {
		_ = args.call(putCancel, 1)
		return
	}
	w.ready = false
}

func (w *window) completed(_ uintptr, args *completedArgs) {
	if w.web == nil {
		return
	}
	var ok int32
	err := args.call(getIsSuccess, uintptr(unsafe.Pointer(&ok)))
	uri, e := w.web.text(getSource)
	if ok == 0 || err != nil || e != nil || uri != pageURL {
		if !w.ready {
			w.fail(errors.New("не удалось открыть встроенную страницу xsteer"))
		}
		return
	}
	w.ready = true
	w.last = nil
	w.dirty = true
	w.post(w.started)
}

func (w *window) received(_ uintptr, args *messageArgs) {
	src, err := args.text(getMessageSource)
	if err != nil || src != pageURL || !w.ready {
		return
	}
	raw, err := args.text(getWebMessageAsJSON)
	if err != nil {
		return
	}
	ac, err := parseAction(raw)
	if err != nil {
		return
	}
	// Модальные диалоги нельзя открывать из обратного вызова WebView2.
	w.post(func() { w.app.handle(ac) })
}

var memStream = windows.NewLazySystemDLL("shlwapi.dll").NewProc("SHCreateMemStream")

func (w *window) requested(_ uintptr, args *resourceArgs) {
	req, err := args.get(getRequest)
	if err != nil {
		w.fail(err)
		return
	}
	defer req.release()
	uri, _ := req.text(getURI)
	method, _ := req.text(getMethod)
	data, mime := resource(uri)
	status, reason := 200, "OK"
	if method != "GET" || data == nil {
		data, mime = []byte("Not Found"), "text/plain"
		status, reason = 404, "Not Found"
	}
	// SHCreateMemStream копирует данные. Странице не нужен каталог на
	// диске, порт localhost или доступ к остальной файловой системе.
	stream, _, _ := memStream.Call(uintptr(unsafe.Pointer(unsafe.SliceData(data))), uintptr(len(data)))
	if stream == 0 {
		w.fail(errors.New("не удалось создать поток для WebView2"))
		return
	}
	unknown := combridge.IUnknownFromUintptr(stream)
	defer unknown.Release()
	headers := "Content-Type: " + mime + "\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
	var response *comPtr
	err = w.env.call(createWebResourceResponse, stream, uintptr(status), uintptr(unsafe.Pointer(wide(reason))), uintptr(unsafe.Pointer(wide(headers))), uintptr(unsafe.Pointer(&response)))
	if err != nil {
		w.fail(err)
		return
	}
	defer response.release()
	if err = args.call(putResponse, uintptr(unsafe.Pointer(response))); err != nil {
		w.fail(err)
	}
}

func (w *window) resize() {
	if w.controller == nil {
		return
	}
	var bounds win.RECT
	if !win.GetClientRect(w.hwnd, &bounds) {
		return
	}
	c := w.controller
	// RECT передаётся по значению. На arm64 это два регистра,
	// на amd64 — адрес 16-байтовой структуры.
	if runtime.GOARCH == "arm64" {
		words := *(*[2]uintptr)(unsafe.Pointer(&bounds))
		_ = c.call(putBounds, words[0], words[1])
	} else {
		_ = c.call(putBounds, uintptr(unsafe.Pointer(&bounds)))
	}
}

func (w *window) visible(show bool) {
	if c := w.controller; c != nil {
		_ = c.call(putIsVisible, uintptr(win.BoolToBOOL(show)))
	}
}
