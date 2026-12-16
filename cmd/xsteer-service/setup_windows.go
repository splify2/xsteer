package main

import (
	"errors"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/splify2/xsteer/internal/desktop"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// Эти команды вызывает установщик с повышенными правами, через IPC они
// недоступны. На обновлении дожидаемся закрытия Wintun до замены DLL.
func setup(action string) error {
	m, e := mgr.Connect()
	if e != nil {
		return e
	}
	defer m.Disconnect()
	path, e := os.Executable()
	if e != nil {
		return e
	}
	s, e := m.OpenService(desktop.ServiceName)
	if errors.Is(e, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		if action == "--remove" || action == "--unlock" {
			return desktop.ReleaseProtection()
		}
		if action != "--install" {
			return nil
		}
		s, e = m.CreateService(desktop.ServiceName, path, mgr.Config{DisplayName: "xsteer — туннель", StartType: mgr.StartAutomatic, Dependencies: []string{"BFE"}, ErrorControl: mgr.ErrorNormal})
	}
	if e != nil {
		return e
	}
	defer s.Close()
	cfg, e := s.Config()
	if e != nil {
		return e
	}
	if !strings.EqualFold(cfg.BinaryPathName, syscall.EscapeArg(path)) {
		return errors.New("служба с таким именем установлена в другом каталоге")
	}
	st, e := s.Query()
	if e != nil {
		return e
	}
	want := svc.Stopped
	if action == "--install" {
		want = svc.Running
		if st.State == svc.Stopped {
			if e = s.Start(); e != nil {
				return e
			}
		}
	} else if st.State != svc.StopPending && st.State != svc.Stopped {
		if _, e = s.Control(svc.Stop); e != nil {
			return e
		}
	}
	end := time.Now().Add(20 * time.Second)
	for st.State != want {
		if time.Now().After(end) {
			return errors.New("служба не сменила состояние в срок")
		}
		time.Sleep(250 * time.Millisecond)
		st, e = s.Query()
		if e != nil {
			return e
		}
	}
	if action == "--remove" || action == "--unlock" {
		if e = desktop.ReleaseProtection(); e != nil {
			return e
		}
	}
	if action == "--remove" {
		return s.Delete()
	}
	return nil
}
