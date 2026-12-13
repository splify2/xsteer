package transport

import (
	"crypto/tls"
	"encoding/binary"
	"net"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// У tcp-brutal v1 структура параметров упакована без выравнивания.
// v2 также принимает этот вариант без группы.
func tcpDownlink(nc net.Conn, kbps uint32) string {
	if t, ok := nc.(*tls.Conn); ok {
		nc = t.NetConn()
	}
	c, ok := nc.(*net.TCPConn)
	if !ok {
		return "system"
	}
	raw, e := c.SyscallConn()
	if e != nil {
		return "system"
	}
	brutal := false
	if kbps >= 500 {
		data, _ := os.ReadFile("/proc/sys/net/ipv4/tcp_available_congestion_control")
		for _, name := range strings.Fields(string(data)) {
			if name == "brutal" {
				brutal = true
			}
		}
	}
	mode := "system"
	_ = raw.Control(func(fd uintptr) {
		set := func(name string) bool {
			return unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, name) == nil
		}
		if brutal && set("brutal") {
			const tcpBrutalParams = 23301
			p := binary.NativeEndian.AppendUint64(nil, uint64(kbps)*125)
			p = binary.NativeEndian.AppendUint32(p, 15)
			if unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, tcpBrutalParams, string(p)) == nil {
				mode = "brutal"
				return
			}
		}
		if set("bbr") {
			mode = "bbr"
		} else if brutal || kbps == 0 {
			if name, err := unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION); err == nil && name == "brutal" {
				set("cubic")
			}
		}
	})
	return mode
}
