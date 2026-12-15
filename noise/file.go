package noise

import (
	"io"
	"sync"

	"github.com/splify2/xsteer/wire"
)

const payload = wire.MaxPlain - wire.ChannelHeader
const stride = wire.RecHdr + wire.MaxRecord

var batches = sync.Pool{New: func() any { return new([8 * stride]byte) }}

// SendFile читает сразу восемь записей. Раскладываем с конца, чтобы
// шифровать на месте и сохранить последовательность nonce обычного Write.
func (s *Session) SendFile(r io.ReaderAt, off int64, left int, id uint32) error {
	batch := batches.Get().(*[8 * stride]byte)
	defer batches.Put(batch)
	for left > 0 {
		if !s.Channel.Valid() {
			return ErrChannel
		}
		n := min(left, 8*payload)
		records := (n + payload - 1) / payload
		if err := s.S.CheckWrite(n + records*(stride-payload)); err != nil {
			return err
		}
		if _, e := r.ReadAt(batch[:n], off); e != nil {
			return e
		}
		for j := (n - 1) / payload; j >= 0; j-- {
			copy(batch[j*stride+wire.RecHdr+wire.ChannelHeader:], batch[j*payload:min(n, (j+1)*payload)])
		}
		end := 0
		for i := 0; i < n; i += payload {
			size := min(n-i, payload) + wire.ChannelHeader
			row := batch[end : end+wire.RecHdr+size+wire.Tag]
			if e := wire.RecBuild(row, size+wire.Tag); e != nil {
				return e
			}
			(wire.Frame{Service: s.Service, Op: 2, ID: id}).Put(row[wire.RecHdr:])
			if _, e := s.Tx.Seal(row[wire.RecHdr:], size, row[:wire.RecHdr], s.S.TxNext()+uint64(end)); e != nil {
				return e
			}
			end += len(row)
		}
		if s.Pace != nil {
			if err := s.Pace(n); err != nil {
				return err
			}
		}
		if e := s.S.WriteRaw(batch[:end]); e != nil {
			return e
		}
		off += int64(n)
		left -= n
	}
	return nil
}
