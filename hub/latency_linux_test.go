//go:build xtunbench

package hub

import (
	"encoding/binary"
	"time"

	"github.com/splify2/xsteer/csum"
	"github.com/splify2/xsteer/tests/xtun/latency"
)

// Диагностический трафик входит в тот же TUN, что и внутренний TCP.
// Внешний UDP-релей применяет одну дисциплину ко всем зашифрованным пакетам.
type benchEcho struct {
	hub        bool
	game, ping latency.Probe
}

func (d *benchTun) probe() {
	for _, proto := range []byte{17, 1} {
		b := make([]byte, 20, 128)
		b[0], b[8], b[9] = 0x45, 64, proto
		copy(b[12:], []byte{10, 79, 0, 2, 10, 79, 0, 1})
		if proto == 17 {
			b = binary.BigEndian.AppendUint16(b, 45001)
			b = binary.BigEndian.AppendUint16(b, latency.Port)
			b = binary.BigEndian.AppendUint32(b, 108<<16)
			b = append(b, d.echo.game.Send(false)...)
		} else {
			b = append(b, d.echo.ping.Send(true)...)
		}
		binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
		binary.BigEndian.PutUint16(b[10:], csum.Of(b[:20]))
		d.ready <- b
	}
}
func (d *benchTun) reflect(b []byte) {
	if !d.echo.hub {
		if b[9] == 17 {
			d.echo.game.Reply(b[28:])
		} else {
			d.echo.ping.Reply(b[20:])
		}
		return
	}
	p := append([]byte(nil), b...)
	p[15], p[19] = p[19], p[15]
	if p[9] == 17 {
		p[20], p[21], p[22], p[23] = p[22], p[23], p[20], p[21]
	} else {
		p[20], p[22], p[23] = 0, 0, 0
		binary.BigEndian.PutUint16(p[22:], csum.Of(p[20:]))
	}
	d.ready <- p
}
func (d *benchTun) report(start, end time.Time) {
	for name, p := range map[string]*latency.Probe{"udp": &d.echo.game, "icmp": &d.echo.ping} {
		p.Report("idle-"+name, time.Time{}, start)
		p.Report("load-"+name, start, end)
		p.Report("steady-"+name, start.Add(3*time.Second), end)
	}
}
