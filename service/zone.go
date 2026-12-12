package service

import (
	"encoding/binary"
	"strings"
	"time"

	"github.com/splify2/xsteer/xlink"
)

// zoneAnswer возвращает nil только для вопросов вне внутренней зоны.
// Запрос с неизвестным именем или недоступным каталогом не покидает хаб.
func zoneAnswer(q []byte, load func() xlink.Directory) []byte {
	end := Question(q)
	if end == 0 {
		return nil
	}
	var labels []string
	for i := 12; q[i] != 0; {
		n := int(q[i])
		labels = append(labels, string(q[i+1:i+1+n]))
		i += 1 + n
	}
	if len(labels) == 0 || !strings.EqualFold(labels[len(labels)-1], "xst") {
		return nil
	}
	b := append([]byte(nil), q[:end]...)
	b[2] = 0x84 | q[2]&1
	b[3] = 3
	clear(b[6:12])
	if load == nil {
		return b
	}
	d := load()
	now := uint64(time.Now().Unix())
	if now < d.Start || now >= d.End {
		b[3] = 2
		return b
	}
	for _, l := range labels {
		if strings.Contains(l, ".") {
			return b
		}
	}
	name := strings.ToLower(strings.Join(labels, "."))
	qt := binary.BigEndian.Uint16(q[end-4:])
	put := func(ip []byte) {
		b[7]++
		b = append(b, 0xc0, 12, 0, byte(qt), 0, 1)
		b = binary.BigEndian.AppendUint32(b, uint32(min(60, d.End-now)))
		b = append(b, 0, byte(len(ip)))
		b = append(b, ip...)
	}
	for _, v := range d.Nodes {
		if v.Name != name {
			continue
		}
		b[3] = 0
		if qt == 1 {
			if v.IPv4 != [4]byte{} {
				put(v.IPv4[:])
			}
			if v.Tunnel != [4]byte{} && v.Tunnel != v.IPv4 {
				put(v.Tunnel[:])
			}
		} else if qt == 28 && v.IPv6 != [16]byte{} {
			put(v.IPv6[:])
		}
		break
	}
	return b
}
