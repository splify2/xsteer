package service

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"time"

	"github.com/splify2/xsteer/xlink"
)

// ZoneAnswer обрабатывает всю зону xst локально, в том числе неизвестные имена.
// Вопрос уже прошёл проверку Question. Исходный регистр в ответе сохраняется.
func ZoneAnswer(q []byte, directory func() xlink.Directory) []byte {
	end := Question(q)
	if end == 0 {
		return nil
	}
	var labels []string
	for i := 12; q[i] != 0; {
		n := int(q[i])
		i++
		labels = append(labels, string(q[i:i+n]))
		i += n
	}
	if len(labels) == 0 || !strings.EqualFold(labels[len(labels)-1], "xst") {
		return nil
	}
	b := append([]byte(nil), q[:end]...)
	b[2] = 0x84 | q[2]&1
	b[3] = 3
	b[10] = 0
	b[11] = 0
	if directory == nil {
		return b
	}
	for _, label := range labels {
		if strings.Contains(label, ".") {
			return b
		}
	}
	d := directory()
	now := uint64(time.Now().Unix())
	if now < d.Start || now >= d.End {
		return b
	}
	name := strings.ToLower(strings.Join(labels, "."))
	typ := binary.BigEndian.Uint16(q[end-4:])
	for _, n := range d.Nodes {
		if n.Name != name {
			continue
		}
		b[3] = 0
		var sent netip.Addr
		for _, a := range []netip.Addr{n.Addr.Addr(), n.IPv6, n.Tunnel} {
			if a == sent || !(a.Is4() && typ == 1 || a.Is6() && typ == 28) {
				continue
			}
			sent = a
			b[7]++
			b = append(b, 0xc0, 12, 0, byte(typ), 0, 1)
			b = binary.BigEndian.AppendUint32(b, uint32(min(60, d.End-now)))
			b = binary.BigEndian.AppendUint16(b, uint16(len(a.AsSlice())))
			b = append(b, a.AsSlice()...)
		}
		break
	}
	return b
}
