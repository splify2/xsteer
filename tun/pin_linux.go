//go:build linux && !android

package tun

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Уведённый в TUN маршрут состоит из двух /1. Физический /0 остаётся
// в основной таблице. Привязка сокета не исключает весь адрес хаба.
func DialControl(dev string) (func(string, string, syscall.RawConn) error, uint32, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, "ip", "-j", "-4", "route", "show", "default").Output()
	if err != nil {
		return nil, 0, err
	}
	var rows []struct {
		Dev    string
		Metric uint32
	}
	if err := json.Unmarshal(b, &rows); err != nil {
		return nil, 0, err
	}
	var best *net.Interface
	var metric uint32
	for _, r := range rows {
		if r.Dev == dev || r.Dev == "" || best != nil && r.Metric >= metric {
			continue
		}
		if iface, err := net.InterfaceByName(r.Dev); err == nil && iface.Flags&net.FlagUp != 0 {
			best, metric = iface, r.Metric
		}
	}
	if best == nil {
		return nil, 0, errors.New("нет физического маршрута по умолчанию")
	}
	return func(_, _ string, raw syscall.RawConn) error {
		var bindErr error
		err := raw.Control(func(fd uintptr) {
			bindErr = unix.BindToDevice(int(fd), best.Name)
		})
		return errors.Join(err, bindErr)
	}, uint32(best.Index), nil
}
