package transport

import (
	"crypto/tls"
	"encoding/binary"
	"net"
	"os"
	"strings"
	"time"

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

// Не ограничиваем SO_SNDBUF: в нём остаются в том числе отправленные
// байты за весь RTT. Ограничиваем только хвост до передачи в TCP.
func tuneTCP(nc net.Conn) func() {
	if t, ok := nc.(*tls.Conn); ok {
		nc = t.NetConn()
	}
	c, ok := nc.(*net.TCPConn)
	if !ok {
		return nil
	}
	raw, e := c.SyscallConn()
	if e != nil {
		return nil
	}
	_ = raw.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, 32<<10) })
	var p tcpPacer
	return func() {
		now := time.Now()
		if now.Before(p.next) {
			return
		}
		p.next = now.Add(50 * time.Millisecond)
		_ = raw.Control(func(fd uintptr) {
			info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
			if err != nil {
				return
			}
			if limit := p.sample(now, info); limit != 0 && limit != info.Max_pacing_rate {
				_ = unix.SetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_MAX_PACING_RATE, limit)
			}
		})
	}
}

// Не трогаем установленный извне предел. При росте RTT ограничиваем
// темп ядра по верхней огибающей доставки. Одна задержанная серия ACK
// не должна надолго обрушить оценку пропускной способности.
type tcpPacer struct {
	at, next             time.Time
	acked, ceiling, rate uint64
	recent               [4]uint64
	index                int
}

func (p *tcpPacer) sample(now time.Time, v *unix.TCPInfo) uint64 {
	if p.at.IsZero() {
		p.ceiling = v.Max_pacing_rate
		p.at, p.acked = now, v.Bytes_acked
		return 0
	}
	dt := now.Sub(p.at)
	base := time.Duration(v.Min_rtt) * time.Microsecond
	if dt < max(50*time.Millisecond, base) || base < 5*time.Millisecond || base > time.Second {
		return 0
	}
	p.next = now.Add(max(50*time.Millisecond, base))
	bytes := v.Bytes_acked - p.acked
	p.acked, p.at = v.Bytes_acked, now
	if dt > 500*time.Millisecond {
		p.rate = 0
		clear(p.recent[:])
		return p.ceiling
	}
	p.recent[p.index] = bytes * 1_000_000 / uint64(dt.Microseconds())
	p.index = (p.index + 1) % len(p.recent)
	peak := max(p.recent[0], p.recent[1], p.recent[2], p.recent[3])
	if peak < 1_000_000 || bytes < 16384 {
		return 0
	}
	if v.Rtt > v.Min_rtt+5000 {
		if p.rate == 0 {
			p.rate = peak
		}
		p.rate = max(p.rate*97/100, min(p.rate, peak*99/100))
	} else if p.rate > 0 && v.Rtt < v.Min_rtt+3000 {
		p.rate += p.rate / 32
	}
	p.rate = min(p.rate, p.ceiling)
	return p.rate
}
