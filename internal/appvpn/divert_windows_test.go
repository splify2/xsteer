package appvpn

import (
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Для проверки DLL без установки драйвера положите её рядом с EXE теста.
func TestБиблиотекаWinDivert(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("нет драйвера")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(exe), "WinDivert.dll")
	if _, err = os.Stat(path); os.IsNotExist(err) {
		t.Skip("нет DLL")
	}
	lib, err := windows.LoadDLL(path)
	if err != nil {
		t.Fatal(err)
	}
	defer lib.Release()
	for _, name := range []string{"WinDivertOpen", "WinDivertRecvEx", "WinDivertSendEx", "WinDivertClose", "WinDivertShutdown"} {
		if _, err = lib.FindProc(name); err != nil {
			t.Fatal(err)
		}
	}
	compile := lib.MustFindProc("WinDivertHelperCompileFilter")
	for layer, f := range map[uintptr]string{networkLayer: networkFilter, flowLayer: "true", socketLayer: "true"} {
		p, _ := windows.BytePtrFromString(f)
		var pos uint32
		ok, _, err := compile.Call(uintptr(unsafe.Pointer(p)), layer, 0, 0, 0, uintptr(unsafe.Pointer(&pos)))
		if ok == 0 {
			t.Fatal(f, pos, err)
		}
	}
}
func TestТекущийПроцесс(t *testing.T) {
	pid := uint32(os.Getpid())
	p, ok := process(pid)
	if !ok || p.PID != pid || p.Path == "" || p.Born == 0 {
		t.Fatal(p)
	}
}
func TestВладелецUDP(t *testing.T) {
	pid := uint32(os.Getpid())
	var startup windows.WSAData
	if err := windows.WSAStartup(0x202, &startup); err != nil {
		t.Fatal(err)
	}
	defer windows.WSACleanup()
	sock, err := windows.Socket(windows.AF_INET, windows.SOCK_DGRAM, windows.IPPROTO_UDP)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.Closesocket(sock)
	if err = windows.Bind(sock, &windows.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	addr, err := windows.Getsockname(sock)
	if err != nil {
		t.Fatal(err)
	}
	a := addr.(*windows.SockaddrInet4)
	ap := netip.AddrPortFrom(netip.AddrFrom4(a.Addr), uint16(a.Port))
	var s sockets
	if owner := s.lookup(Key{ap, remote, UDP}); owner != pid {
		t.Fatal("UDP", ap, owner, pid)
	}
}
