package appvpn

import (
	"encoding/binary"
	"net/netip"

	"github.com/splify2/xsteer/csum"
)

const (
	TCP = 6
	UDP = 17
)

var be = binary.BigEndian

type Key struct {
	Local, Remote netip.AddrPort
	Proto         byte
}
type Interface struct{ Index, Sub uint32 }

// Size отделяет первый IP-пакет в буфере RecvEx.
func Size(b []byte) int {
	if len(b) >= 20 && b[0]>>4 == 4 {
		if n := int(be.Uint16(b[2:])); n >= 20 && n <= len(b) {
			return n
		}
	}
	if len(b) >= 40 && b[0]>>4 == 6 {
		if n := 40 + int(be.Uint16(b[4:])); n <= len(b) {
			return n
		}
	}
	return 0
}

// Parse исключает фрагменты и неполные заголовки. Сравнение IPv6
// нужно для пропуска прямого трафика, в xtun попадает только IPv4.
func Parse(b []byte) (Key, bool) {
	if len(b) == 0 || Size(b) != len(b) {
		return Key{}, false
	}
	var src, dst netip.Addr
	var offset int
	var proto byte
	if b[0]>>4 == 4 {
		offset = int(b[0]&15) * 4
		if offset < 20 || be.Uint16(b[6:])&0x3fff != 0 {
			return Key{}, false
		}
		src = netip.AddrFrom4([4]byte(b[12:]))
		dst = netip.AddrFrom4([4]byte(b[16:]))
		proto = b[9]
	} else {
		src = netip.AddrFrom16([16]byte(b[8:]))
		dst = netip.AddrFrom16([16]byte(b[24:]))
		offset, proto = 40, b[6]
		for proto == 0 || proto == 43 || proto == 60 {
			if offset+2 > len(b) {
				return Key{}, false
			}
			proto, offset = b[offset], offset+(int(b[offset+1])+1)*8
		}
	}
	if offset+8 > len(b) {
		return Key{}, false
	}
	data := b[offset:]
	switch proto {
	case TCP:
		if len(data) < 20 || data[12]>>4 < 5 || int(data[12]>>4)*4 > len(data) {
			return Key{}, false
		}
	case UDP:
		if int(be.Uint16(data[4:])) != len(data) {
			return Key{}, false
		}
	default:
		return Key{}, false
	}
	return Key{netip.AddrPortFrom(src, be.Uint16(data)), netip.AddrPortFrom(dst, be.Uint16(data[2:])), proto}, true
}

// Полный пересчёт нужен даже при замене одного адреса. На выходе
// Windows могла оставить вычисление исходной суммы сетевой карте.
func checksums(b []byte) {
	h := int(b[0]&15) * 4
	be.PutUint16(b[10:], 0)
	be.PutUint16(b[10:], csum.Of(b[:h]))
	segment := b[h:]
	at := 16
	if b[9] == UDP {
		at = 6
	}
	be.PutUint16(segment[at:], 0)
	pseudo := csum.PseudoV4(b[12:], b[16:], b[9], len(segment))
	c := csum.Fold(csum.Sum(segment) + pseudo)
	if c == 0 && b[9] == UDP {
		c = 65535
	}
	be.PutUint16(segment[at:], c)
}

func rewrite(b []byte, ap netip.AddrPort, reply bool) {
	i, j := 12, int(b[0]&15)*4
	if reply {
		i += 4
		j += 2
	}
	addr := ap.Addr().As4()
	copy(b[i:], addr[:])
	be.PutUint16(b[j:], ap.Port())
	checksums(b)
}

// Для DF сообщаем стеку MTU туннеля. Исходный заголовок и первые
// восемь байт транспорта нужны системе для поиска сокета.
func fragmentNeeded(p []byte, mtu uint16) []byte {
	checksums(p)
	n := int(p[0]&15)*4 + 8
	copy(p[28:], p[:n])
	p = p[:28+n]
	clear(p[:28])
	p[0], p[8], p[9] = 0x45, 64, 1
	be.PutUint16(p[2:], uint16(len(p)))
	copy(p[12:16], p[44:48])
	copy(p[16:20], p[40:44])
	be.PutUint16(p[10:], csum.Of(p[:20]))
	p[20], p[21] = 3, 4
	be.PutUint16(p[26:], mtu)
	be.PutUint16(p[22:], csum.Of(p[20:]))
	return p
}

// Без DF длинную датаграмму режем уже после NAT и пересчёта UDP.
// Заголовки с опциями здесь исключены, их копирование зависит от типа.
func (d *Device) fragments(b []byte, state uint64, mtu int) {
	step := (mtu - 20) &^ 7
	if (len(b)-20+step-1)/step > cap(d.queue)-len(d.queue) {
		return
	}
	var f frame
	f.epoch = state
	copy(f.data[:20], b[:20])
	for off := 0; off < len(b)-20; off += step {
		n := min(step, len(b)-20-off)
		field := uint16(off / 8)
		if off+n < len(b)-20 {
			field |= 0x2000
		}
		f.n = 20 + copy(f.data[20:], b[20+off:20+off+n])
		be.PutUint16(f.data[2:], uint16(f.n))
		be.PutUint16(f.data[6:], field)
		be.PutUint16(f.data[10:], 0)
		be.PutUint16(f.data[10:], csum.Of(f.data[:20]))
		d.queue <- f // единственный отправитель заранее проверил место
	}
}
