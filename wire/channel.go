package wire

import (
	"encoding/binary"
	"errors"
	"time"
)

const ChannelHeader = 8

var ErrChannel = errors.New("служба не согласована или сертификат истёк")

type Frame struct {
	Service, Op byte
	ID          uint32
}

func (f Frame) Put(dst []byte) {
	dst[0], dst[1], dst[2], dst[3] = f.Service, 1, f.Op, 0
	binary.BigEndian.PutUint32(dst[4:], f.ID)
}
func ParseFrame(b []byte, service byte) (Frame, []byte, error) {
	if len(b) < ChannelHeader || len(b) > MaxPlain || service == 0 || b[0] != service || b[1] != 1 || b[2] == 0 || b[3] != 0 {
		return Frame{}, nil, ErrChannel
	}
	return Frame{b[0], b[2], binary.BigEndian.Uint32(b[4:])}, b[ChannelHeader:], nil
}
func (s *Stream) TunPayload(b []byte) ([]byte, error) {
	if s.Until == 0 {
		return b, nil
	}
	f, p, e := ParseFrame(b, 1)
	if e != nil || f.Op != 1 || f.ID != 0 || s.Expired() {
		return nil, ErrChannel
	}
	return p, nil
}
func (s *Stream) Expired() bool { return s.Until != 0 && uint64(time.Now().Unix()) >= s.Until }
