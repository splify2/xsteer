package appvpn

import (
	"encoding/binary"
	"net/netip"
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

func sum(b []byte, n uint32) uint32 {
	for len(b) >= 2 {
		n += uint32(be.Uint16(b))
		b = b[2:]
	}
	if len(b) != 0 {
		n += uint32(b[0]) << 8
	}
	return n
}
func finish(n uint32) uint16 {
	for n > 65535 {
		n = n>>16 + n&65535
	}
	return ^uint16(n)
}

// Полный пересчёт нужен даже при замене одного адреса. На выходе
// Windows могла оставить вычисление исходной суммы сетевой карте.
func checksums(b []byte) {
	h := int(b[0]&15) * 4
	be.PutUint16(b[10:], 0)
	be.PutUint16(b[10:], finish(sum(b[:h], 0)))
	segment := b[h:]
	at := 16
	if b[9] == UDP {
		at = 6
	}
	be.PutUint16(segment[at:], 0)
	pseudo := sum(b[12:20], uint32(len(segment))+uint32(b[9]))
	c := finish(sum(segment, pseudo))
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
