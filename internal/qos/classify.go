package qos

import (
	"encoding/binary"
	"math/bits"
)

// Обе стороны соединения используют один и тот же бюджет. Ограничение
// применяется к эвристикам, правила владельца проверяются отдельно.
func (f *flow) classify(k key, a, b *direction, p []byte, off int, ms, gap int64) Class {
	if k.proto == 1 {
		f.class = Fast
		return Fast
	}
	if ms-f.window >= 250 {
		f.window = ms
		f.count, f.volume = 0, 0
	}
	f.volume += len(p)
	f.count++
	if f.count > 256 || f.volume > 192000 {
		f.busyUntil = ms + 1000
		f.fastUntil = 0
	}
	dt := uint64(ms - f.first)
	heavy, other := a, b
	if b.bytes > a.bytes {
		heavy, other = b, a
	}
	if !f.bulk && dt >= 2500 && heavy.bytes >= dt*128 && heavy.bytes > other.bytes*4 &&
		heavy.large*3 >= heavy.packets*2 && (k.proto == 17 || other.growth || heavy.bytes >= dt*512) {
		f.bulk = true
	}
	f.class = Normal
	if f.bulk {
		f.class = Bulk
	}
	urgent := false
	if k.proto == 6 {
		th := int(p[off+12]>>4) * 4
		body := len(p) - off - th
		if th >= 20 && body >= 0 {
			urgent = body == 0 && p[off+13]&0x17 != 0
			if a.large+b.large >= 4 {
				f.fastUntil = 0
			}
			if ms >= f.busyUntil && body > 0 && body <= 256 && a.large+b.large < 4 {
				f.fastUntil = ms + 2000
			}
		}
	} else {
		payload := p[off+8:]
		n := int(binary.BigEndian.Uint16(p[off+4:]))
		if n < 8 || n > len(payload)+8 {
			payload = nil
		} else {
			payload = payload[:n-8]
		}
		media := a.observeUDP(payload, len(p), gap)
		if ms >= f.busyUntil {
			urgent = len(p) <= 300
			if media || gamePort(k.x) || gamePort(k.y) ||
				ms-b.at <= 250 && a.regular() && b.regular() &&
					(a.compact() && b.compact() || (k.x == 443 || k.y == 443) && a.quic() && b.quic()) {
				f.fastUntil = ms + 2000
			}
		}
	}
	if k.x == 53 || k.y == 53 {
		f.class = Fast
		return Fast
	}
	if (k.proto == 17 || f.class != Bulk) && ms < f.fastUntil {
		f.class = Fast
	}
	if urgent && (k.proto == 6 || f.class != Bulk) {
		return Fast
	}
	return f.class
}

func gamePort(x uint16) bool {
	switch {
	case x == 3074, x >= 3478 && x <= 3481, x == 5349, x >= 19302 && x <= 19309,
		x >= 27000 && x <= 27100, x >= 7000 && x <= 8000, x == 3659, x == 19132, x == 19133:
		return true
	}
	return false
}
func (d *direction) regular() bool { return bits.OnesCount8(d.rhythm) >= 6 }
func (d *direction) compact() bool { return bits.OnesCount8(d.small) >= 6 }
func (d *direction) quic() bool    { return bits.OnesCount8(d.media) >= 6 }

func (d *direction) observeUDP(p []byte, size int, gap int64) bool {
	if gap > 250 {
		d.rhythm, d.small, d.media, d.rtp = 0, 0, 0, false
	}
	d.rhythm <<= 1
	d.small <<= 1
	d.media <<= 1
	if d.packets > 1 && gap >= 7 && gap <= 51 {
		d.rhythm++
	}
	if size <= 300 {
		d.small++
	}
	if len(p) >= 16 && p[0]&0xc0 == 0x40 {
		d.media++
	}
	be := binary.BigEndian
	if len(p) >= 20 && p[0]&0xc0 == 0 && be.Uint32(p[4:]) == 0x2112a442 && be.Uint16(p[2:])%4 == 0 && int(be.Uint16(p[2:])) == len(p)-20 {
		return true // STUN, включая TURN поверх STUN
	}
	// У TURN ChannelData нет cookie. Требуем вложенный заголовок RTP/RTCP.
	if len(p) >= 4 && p[0]&0xc0 == 0x40 && int(be.Uint16(p[2:])) == len(p)-4 {
		p = p[4:]
	}
	if len(p) < 8 || p[0]>>6 != 2 {
		return false
	}
	if p[1] >= 192 && p[1] <= 223 {
		length := 4 * (int(be.Uint16(p[2:])) + 1)
		return length >= 8 && length <= len(p)
	}
	if len(p) < 12+4*int(p[0]&15) {
		return false
	}
	seq, id := be.Uint16(p[2:]), be.Uint32(p[8:])
	ok := d.rtp && id == d.ssrc && seq-d.rtpSeq >= 1 && seq-d.rtpSeq <= 8
	d.rtp, d.ssrc, d.rtpSeq = true, id, seq
	return ok
}

// PureACK не включает SYN, FIN и RST. Биты ECE и CWR допускаются.
func PureACK(p []byte) bool {
	if len(p) < 40 || p[0]>>4 != 4 || p[9] != 6 || p[6]&63 != 0 || p[7] != 0 {
		return false
	}
	off := int(p[0]&15) * 4
	if off < 20 || off+20 > len(p) {
		return false
	}
	th := int(p[off+12]>>4) * 4
	return th >= 20 && off+th == len(p) && p[off+13]&0x3f == 0x10
}
