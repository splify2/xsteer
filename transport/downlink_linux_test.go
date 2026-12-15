package transport

import (
	"crypto/tls"
	"net"
	"testing"
	"time"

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

func TestPacingCeiling(t *testing.T) {
	var p tcpPacer
	now := time.Now()
	v := unix.TCPInfo{Min_rtt: 40000, Rtt: 41000, Max_pacing_rate: 25_000_000}
	step := func() uint64 {
		now = now.Add(50 * time.Millisecond)
		v.Bytes_acked += 1_250_000
		return p.sample(now, &v)
	}
	if step() != 0 || step() != 0 {
		t.Fatal("ограничение без очереди")
	}
	v.Rtt = 49000
	if got := step(); got != 24_750_000 {
		t.Fatal(got)
	}
	v.Rtt = 41000
	if got := step(); got != v.Max_pacing_rate {
		t.Fatal(got)
	}
}
