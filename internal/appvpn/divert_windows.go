package appvpn

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	networkFilter = "outbound and !loopback and (tcp or udp or fragment)"
	networkLayer  = 0
	flowLayer     = 2
	socketLayer   = 3
	sniffRecvOnly = 1 | 4
)

type driver struct {
	lib                               *windows.DLL
	open, recv, send, shutdown, close *windows.Proc
	network, flows, sockets           uintptr
}

func load() (*driver, error) {
	if runtime.GOARCH != "amd64" {
		return nil, errors.New("для ARM64 нет подписанного драйвера в WinDivert 2.2.2")
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	lib, err := windows.LoadDLL(filepath.Join(filepath.Dir(exe), "WinDivert.dll"))
	if err != nil {
		return nil, fmt.Errorf("загрузка DLL — %w", err)
	}
	d := &driver{lib: lib}
	for name, ptr := range map[string]**windows.Proc{
		"WinDivertOpen": &d.open, "WinDivertRecvEx": &d.recv, "WinDivertSendEx": &d.send,
		"WinDivertShutdown": &d.shutdown, "WinDivertClose": &d.close,
	} {
		if *ptr, err = lib.FindProc(name); err != nil {
			lib.Release()
			return nil, err
		}
	}
	for _, cfg := range []struct {
		dst          *uintptr
		layer, flags uintptr
		filter       string
	}{
		{&d.sockets, socketLayer, sniffRecvOnly, "true"},
		{&d.flows, flowLayer, sniffRecvOnly, "true"},
		{&d.network, networkLayer, 0, networkFilter},
	} {
		filter, _ := windows.BytePtrFromString(cfg.filter)
		h, _, e := d.open.Call(uintptr(unsafe.Pointer(filter)), cfg.layer, 0, cfg.flags)
		if h == uintptr(windows.InvalidHandle) || h == 0 {
			d.release()
			return nil, fmt.Errorf("открытие слоя %d — %w", cfg.layer, e)
		}
		*cfg.dst = h
	}
	return d, nil
}

func (d *driver) stop() {
	for _, h := range []uintptr{d.network, d.sockets, d.flows} {
		d.shutdown.Call(h, 1) // WINDIVERT_SHUTDOWN_RECV разблокирует RecvEx
	}
}
func (d *driver) release() {
	for _, h := range []uintptr{d.network, d.sockets, d.flows} {
		if h != 0 {
			d.close.Call(h)
		}
	}
	d.lib.Release()
}

func (d *driver) receive(h uintptr, b *batch) (int, error) {
	b.addrBytes = uint32(unsafe.Sizeof(b.addrs))
	var data *byte
	if len(b.data) > 0 {
		data = &b.data[0]
	}
	ok, _, err := d.recv.Call(h, uintptr(unsafe.Pointer(data)), uintptr(len(b.data)), uintptr(unsafe.Pointer(&b.length)), 0, uintptr(unsafe.Pointer(&b.addrs[0])), uintptr(unsafe.Pointer(&b.addrBytes)), 0)
	if ok == 0 {
		return 0, err
	}
	if b.addrBytes == 0 || b.addrBytes%addressSize != 0 || b.addrBytes > batchSize*addressSize || int(b.length) > len(b.data) {
		return 0, errors.New("некорректная длина пачки WinDivert")
	}
	return int(b.addrBytes) / addressSize, nil
}
func (d *driver) inject(b *batch, length, count int) error {
	if count == 0 {
		return nil
	}
	ok, _, err := d.send.Call(d.network, uintptr(unsafe.Pointer(&b.data[0])), uintptr(length), uintptr(unsafe.Pointer(&b.sent)), 0, uintptr(unsafe.Pointer(&b.addrs[0])), uintptr(count*addressSize), 0)
	if ok == 0 {
		// У отдельного пакета мог истечь TTL или исчезнуть маршрут.
		// Такое событие не означает отказ дескриптора перехвата.
		if err == windows.ERROR_HOST_UNREACHABLE || err == windows.ERROR_NETWORK_UNREACHABLE {
			return nil
		}
		return err
	}
	if int(b.sent) != length {
		return errors.New("неполная отправка WinDivert")
	}
	return nil
}
