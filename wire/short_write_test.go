package wire

import (
	"io"
	"testing"
)

// Промежуточный писатель ошибочно вернул успех при неполной передаче.
type shortStream struct{}

func (shortStream) Read(b []byte) (int, error)  { return 0, io.EOF }
func (shortStream) Write(b []byte) (int, error) { return len(b) - 1, nil }

func TestStreamShortWrite(t *testing.T) {
	for _, raw := range []bool{false, true} {
		s := NewStream(shortStream{})
		var err error
		if raw {
			err = s.WriteRaw(make([]byte, 27))
		} else {
			err = s.WriteRecord(make([]byte, HdrRoom+27), 27, nil)
		}
		if err != io.ErrShortWrite || s.TxNext() != 27 {
			t.Errorf("raw=%v, смещение %d, ошибка %v", raw, s.TxNext(), err)
		}
	}
}
