package service

import (
	"bytes"
	"encoding/binary"
	"net"
	"time"

	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/xlink"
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
func ServeDNS(s *noise.Session, port int) error {
	return ServeZone(s, port, nil)
}
func ServeZone(s *noise.Session, port int, load func() xlink.Directory) error {
	return ServeZoneAt(s, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}, load)
}

// ServeZoneAt использует резолвер ноды. Внутренние имена никогда ему не передаются.
func ServeZoneAt(s *noise.Session, upstream *net.UDPAddr, load func() xlink.Directory) error {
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
	defer func() {
		if sock != nil {
			sock.Close()
		}
	}()
	var buf [4097]byte
	for i := 0; i < 256; i++ {
		f, q, e := s.Read()
		if e != nil {
			return e
		}
		if f.Op != 1 || Question(q) == 0 {
			return noise.ErrChannel
		}
		if answer := zoneAnswer(q, load); answer != nil {
			if err := s.Write(2, f.ID, answer); err != nil {
				return err
			}
			continue
		}
		if upstream == nil || upstream.Port <= 0 {
			return noise.ErrChannel
		}
		if sock == nil {
			sock, e = net.DialUDP("udp4", nil, upstream)
			if e != nil {
				return e
			}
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
