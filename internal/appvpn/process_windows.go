package appvpn

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

func process(pid uint32) (Process, bool) {
	if pid == 4 {
		return Process{PID: 4, Path: "System"}, true
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return Process{}, false
	}
	defer windows.CloseHandle(h)
	var buf [1024]uint16
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return Process{}, false
	}
	var born, exit, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &born, &exit, &kernel, &user) != nil {
		return Process{}, false
	}
	var info windows.PROCESS_BASIC_INFORMATION
	if windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation, unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), nil) != nil {
		return Process{}, false
	}
	return Process{pid, uint32(info.InheritedFromUniqueProcessId), uint64(born.HighDateTime)<<32 | uint64(born.LowDateTime), windows.UTF16ToString(buf[:n])}, true
}

// Processes не передаёт пути из GUI в службу в качестве доказательства PID.
// Служба запрашивает образ и время создания самостоятельно.
func Processes() ([]Process, error) {
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	var out []Process
	for err = windows.Process32First(h, &entry); err == nil; err = windows.Process32Next(h, &entry) {
		if p, ok := process(entry.ProcessID); ok && ValidEXE(p.Path, false) {
			out = append(out, p)
		}
	}
	if err != windows.ERROR_NO_MORE_FILES {
		return nil, err
	}
	return out, nil
}

var (
	ipHelper = windows.NewLazySystemDLL("iphlpapi.dll")
	tcpTable = ipHelper.NewProc("GetExtendedTcpTable")
	udpTable = ipHelper.NewProc("GetExtendedUdpTable")
)

type sockets struct{ buf []byte }

// Для уже открытых соединений нет события FLOW. Запрашиваем владельца
// только на промахе. Буфер разделяет один читатель NETWORK.
func (s *sockets) lookup(k Key) uint32 {
	family := uintptr(windows.AF_INET)
	if k.Local.Addr().Is6() {
		family = windows.AF_INET6
	}
	proc, class := udpTable, uintptr(1) // UDP_TABLE_OWNER_PID
	if k.Proto == TCP {
		proc, class = tcpTable, 5
	} // TCP_TABLE_OWNER_PID_ALL
	if s.buf == nil {
		s.buf = make([]byte, 64<<10)
	}
	for range 3 {
		n := uint32(len(s.buf))
		status, _, _ := proc.Call(uintptr(unsafe.Pointer(&s.buf[0])), uintptr(unsafe.Pointer(&n)), 0, family, class, 0)
		if status == 0 && int(n) <= len(s.buf) {
			return owner(s.buf[:n], k)
		}
		if status != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) || n == 0 || n > 16<<20 {
			break
		}
		s.buf = make([]byte, n)
	}
	return 0
}
