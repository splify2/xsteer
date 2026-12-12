package desktop

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const pipeName = `\\.\pipe\xsteer.tunnel.v2`

func handle(conn net.Conn) windows.Handle {
	return windows.Handle(conn.(interface{ Fd() uintptr }).Fd())
}

// Перед передачей профиля сверяем PID владельца канала с SCM.
// Запрашиваем только право опроса службы, доступное обычному пользователю.
func trusted(conn net.Conn) bool {
	var pid uint32
	if windows.GetNamedPipeServerProcessId(handle(conn), &pid) != nil || pid == 0 {
		return false
	}
	scm, e := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if e != nil {
		return false
	}
	defer windows.CloseServiceHandle(scm)
	name, _ := windows.UTF16PtrFromString(ServiceName)
	h, e := windows.OpenService(scm, name, windows.SERVICE_QUERY_STATUS)
	if e != nil {
		return false
	}
	service := mgr.Service{Handle: h}
	defer service.Close()
	st, e := service.Query()
	return e == nil && st.State == svc.Running && st.ProcessId == pid
}

func Call(ctx context.Context, cmd Command) (Status, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	conn, e := winio.DialPipeAccess(ctx, pipeName, windows.GENERIC_READ|windows.FILE_WRITE_DATA)
	if e != nil {
		return Status{}, errors.New("служба xsteer недоступна, проверьте установку")
	}
	defer conn.Close()
	if !trusted(conn) {
		return Status{}, errors.New("канал не принадлежит службе xsteer")
	}
	end, _ := ctx.Deadline()
	conn.SetDeadline(end)
	if e = writeMessage(conn, cmd); e != nil {
		return Status{}, e
	}
	var st Status
	e = readMessage(conn, &st)
	return st, e
}

// Разрешаем управление только пользователю активной локальной консоли.
// go-winio отклоняет удалённых клиентов, ACL не даёт IU создавать экземпляры.
func consoleClient(conn net.Conn) bool {
	var pid, session uint32
	if windows.GetNamedPipeClientProcessId(handle(conn), &pid) != nil || windows.ProcessIdToSessionId(pid, &session) != nil || session != windows.WTSGetActiveConsoleSessionId() {
		return false
	}
	var user windows.Token
	if windows.WTSQueryUserToken(session, &user) != nil {
		return false
	}
	defer user.Close()
	ph, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if e != nil {
		return false
	}
	defer windows.CloseHandle(ph)
	var token windows.Token
	if windows.OpenProcessToken(ph, windows.TOKEN_QUERY, &token) != nil {
		return false
	}
	defer token.Close()
	a, e := user.GetTokenUser()
	if e != nil {
		return false
	}
	b, e := token.GetTokenUser()
	return e == nil && a.User.Sid.Equals(b.User.Sid)
}

func Listen() (net.Listener, error) {
	return winio.ListenPipe(pipeName, &winio.PipeConfig{SecurityDescriptor: "D:P(A;;GA;;;SY)(A;;0x12008b;;;IU)", InputBufferSize: 16384, OutputBufferSize: 16384})
}
func (c *Controller) Serve(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	if !consoleClient(conn) {
		return
	}
	var cmd Command
	if readMessage(conn, &cmd) != nil {
		return
	}
	if writeMessage(conn, c.Handle(ctx, cmd)) == nil {
		// Дождаться чтения ответа клиентом до закрытия экземпляра канала.
		var ack [1]byte
		_, _ = conn.Read(ack[:])
	}
}
