package xlink

import (
	"crypto/tls"
	"net"

	"golang.org/x/sys/unix"
)

func tcpStats(nc net.Conn) (r Counters) {
	if t, ok := nc.(*tls.Conn); ok {
		nc = t.NetConn()
	}
	c, ok := nc.(*net.TCPConn)
	if !ok {
		return
	}
	raw, e := c.SyscallConn()
	if e != nil {
		return
	}
	raw.Control(func(fd uintptr) {
		s, e := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if e == nil {
			r = Counters{RTT: s.Rtt, Acked: s.Bytes_acked, Sent: uint64(s.Data_segs_out), Lost: uint64(s.Total_retrans)}
		}
	})
	return
}
