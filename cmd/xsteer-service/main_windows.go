// Служба владеет единственным адаптером. Конфигурационные файлы и
// произвольные команды от пользователя ей недоступны.
package main

import (
	"context"
	"fmt"
	"os"
	"sync"

	"github.com/splify2/xsteer/internal/desktop"
	"golang.org/x/sys/windows/svc"
)

type handler struct{}

func (handler) Execute(_ []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending}
	if err := desktop.RecoverProtection(); err != nil {
		return true, 3
	}
	ln, e := desktop.Listen()
	if e != nil {
		return true, 1
	}
	ctx, cancel := context.WithCancel(context.Background())
	ctl := desktop.NewController(desktop.RunTunnel)
	ctl.ReleaseIdle = desktop.ReleaseProtection
	var wg sync.WaitGroup
	failed := make(chan struct{})
	wg.Go(func() {
		defer close(failed)
		slots := make(chan struct{}, 8)
		for {
			conn, e := ln.Accept()
			if e != nil {
				return
			}
			select {
			case slots <- struct{}{}:
			default:
				conn.Close()
				continue
			}
			wg.Go(func() { defer func() { <-slots }(); ctl.Serve(ctx, conn) })
		}
	})
	running := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown | svc.AcceptSessionChange}
	changes <- running
	var code uint32
loop:
	for {
		select {
		case <-failed:
			code = 2
			break loop
		case req := <-requests:
			switch req.Cmd {
			case svc.Interrogate:
				changes <- running
			case svc.Stop, svc.Shutdown:
				break loop
			case svc.SessionChange:
				// Отключение консоли или выход пользователя.
				if req.EventType == 2 || req.EventType == 6 {
					ctl.Stop()
				}
			}
		}
	}
	changes <- svc.Status{State: svc.StopPending, WaitHint: 10000}
	cancel()
	ln.Close()
	<-ctl.Stop()
	wg.Wait()
	return code != 0, code
}

func main() {
	if len(os.Args) > 1 {
		if len(os.Args) == 2 && (os.Args[1] == "--install" || os.Args[1] == "--stop" || os.Args[1] == "--remove" || os.Args[1] == "--unlock") {
			if err := setup(os.Args[1]); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		}
		fmt.Println("Служба туннеля xsteer. Запуск через диспетчер служб Windows.")
		return
	}
	if e := svc.Run(desktop.ServiceName, handler{}); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
