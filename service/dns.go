package service

import (
	"bytes"
	"encoding/binary"
	"github.com/splify2/xsteer/xlink"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/splify2/xsteer/noise"
)

// Только стандартный запрос с одним вопросом IN без сжатия имени.
// Вопрос проверяем побайтно и на стороне хаба, и при выдаче клиенту.
func Question(q []byte) int {
	if len(q) < 17 || len(q) > 4096 || q[2]&0xf8 != 0 || q[4] != 0 || q[5] != 1 || binary.BigEndian.Uint32(q[6:]) != 0 {
		return 0
	}
	for i := 12; i < len(q) && i < 267; {
		n := int(q[i])
		i++
		if n > 63 {
			return 0
		}
		if n == 0 {
			if len(q)-i < 4 || binary.BigEndian.Uint16(q[i+2:]) != 1 || binary.BigEndian.Uint16(q[i:]) >= 251 {
				return 0
			}
			return i + 4
		}
		i += n
	}
	return 0
}
func Answer(q, r []byte) bool {
	n := Question(q)
	return n != 0 && len(r) >= n && len(r) <= 4096 && r[2]&0xf8 == 0x80 && bytes.Equal(q[:2], r[:2]) && bytes.Equal(q[4:6], r[4:6]) && bytes.Equal(q[12:n], r[12:n])
}
func ServeDNS(s *noise.Session, port int, directory func() xlink.Directory) error {
	if s.Channel.Mode != 0 {
		return noise.ErrChannel
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		return noise.ErrChannel
	}
	var sock *net.UDPConn
	if port > 0 {
		var e error
		sock, e = net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if e != nil {
			return e
		}
		defer sock.Close()
	}
	var buf [4097]byte
	for i := 0; i < 256; i++ {
		f, q, e := s.Read()
		if e != nil {
			return e
		}
		if f.Op != 1 || Question(q) == 0 {
			return noise.ErrChannel
		}
		if reply := LocalDNS(q, directory); reply != nil {
			if e = s.Write(2, f.ID, reply); e != nil {
				return e
			}
			continue
		}
		if sock == nil {
			return noise.ErrChannel
		}
		sock.SetDeadline(time.Now().Add(2 * time.Second))
		if _, e = sock.Write(q); e != nil {
			return e
		}
		n, e := sock.Read(buf[:])
		if e != nil {
			return e
		}
		if !Answer(q, buf[:n]) {
			return noise.ErrChannel
		}
		if e = s.Write(2, f.ID, buf[:n]); e != nil {
			return e
		}
	}
	return nil
}
func Query(s *noise.Session, q []byte) ([]byte, error) {
	if Question(q) == 0 {
		return nil, noise.ErrChannel
	}
	id := uint32(binary.BigEndian.Uint16(q))
	if e := s.Write(1, id, q); e != nil {
		return nil, e
	}
	f, r, e := s.Read()
	if e != nil {
		return nil, e
	}
	if f.ID != id || f.Op != 2 || !Answer(q, r) {
		return nil, noise.ErrChannel
	}
	return r, nil
}

// Кэш одного слушателя. Сохраняем только прямой положительный ответ
// без CNAME, секций полномочий, дополнительных записей и EDNS.
type cacheEntry struct {
	reply []byte
	ttl   int
	until time.Time
}
type Cache map[string]cacheEntry

func (c Cache) Remember(q, r []byte, now time.Time) {
	n := Question(q)
	if !Answer(q, r) || len(q) != n || len(r) < n+12 || r[2]&2 != 0 || r[3]&15 != 0 ||
		binary.BigEndian.Uint16(r[6:]) != 1 || binary.BigEndian.Uint32(r[8:]) != 0 ||
		binary.BigEndian.Uint16(r[n:]) != 0xc00c || !bytes.Equal(q[n-4:], r[n+2:n+6]) {
		return
	}
	typ := binary.BigEndian.Uint16(q[n-4:])
	size := int(binary.BigEndian.Uint16(r[n+10:]))
	if !(typ == 1 && size == 4 || typ == 28 && size == 16) || n+12+size != len(r) {
		return
	}
	ttl := min(binary.BigEndian.Uint32(r[n+6:]), 60)
	if ttl == 0 {
		return
	}
	if len(c) >= 256 {
		clear(c)
	}
	c[string(q[2:])] = cacheEntry{bytes.Clone(r), n + 6, now.Add(time.Duration(ttl) * time.Second)}
}
func (c Cache) Lookup(q []byte, now time.Time) []byte {
	if len(q) < 2 {
		return nil
	}
	item, ok := c[string(q[2:])]
	if !ok || !now.Before(item.until) {
		return nil
	}
	r := bytes.Clone(item.reply)
	copy(r, q[:2])
	binary.BigEndian.PutUint32(r[item.ttl:], uint32(item.until.Sub(now)/time.Second))
	return r
}

// LocalDNS никогда не передаёт зону .xst во внешний резолвер.
// Для отсутствующего имени возвращает NXDOMAIN, для другого типа NODATA.
func LocalDNS(q []byte, directory func() xlink.Directory) []byte {
	end := Question(q)
	if end == 0 {
		return nil
	}
	var labels []string
	bad := false
	for i := 12; q[i] != 0; {
		l := int(q[i])
		v := string(q[i+1 : i+l+1])
		i += l + 1
		if strings.Contains(v, ".") {
			bad = true
		}
		labels = append(labels, strings.ToLower(v))
	}
	if len(labels) == 0 || labels[len(labels)-1] != "xst" {
		return nil
	}
	r := bytes.Clone(q[:end])
	// Ответ содержит только вопрос и локальные записи, без дополнительного OPT.
	r[10], r[11] = 0, 0
	r[2] = 0x84 | q[2]&1
	r[3] = 3
	if bad || directory == nil {
		return r
	}
	d := directory()
	n, ok := d.Named(strings.Join(labels, "."))
	if !ok {
		return r
	}
	r[3] = 0
	typ := binary.BigEndian.Uint16(q[end-4:])
	for _, addr := range []netip.Addr{n.IPv4, n.IPv6, n.Tunnel} {
		if typ == 1 && addr.Is4() || typ == 28 && addr.Is6() {
			r = append(r, 0xc0, 12, 0, byte(typ), 0, 1, 0, 0, 0, 0, 0, byte(addr.BitLen()/8))
			r = append(r, addr.AsSlice()...)
			r[7]++
		}
	}
	return r
}
