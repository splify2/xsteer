package transport

import (
	"crypto/tls"
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

func TestTCPDownlink(t *testing.T) {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	c, e := net.Dial("tcp4", l.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	s, e := l.Accept()
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	raw, e := s.(*net.TCPConn).SyscallConn()
	if e != nil {
		t.Fatal(e)
	}
	for _, kbps := range []uint32{0, 50000, 0} {
		mode := Downlink(tls.Server(s, &tls.Config{}), kbps)
		var got string
		if err := raw.Control(func(fd uintptr) { got, e = unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION) }); err != nil || e != nil {
			t.Fatal(err, e)
		}
		if mode != "system" && got != mode || got == "brutal" && kbps == 0 || mode == "system" && got == "bbr" {
			t.Fatal(kbps, mode, got)
		}
	}
}
