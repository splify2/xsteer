package noise

import (
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/wire"
	"io"
	"testing"
)

type discardRecords struct{}

func (discardRecords) Read([]byte) (int, error)    { return 0, io.EOF }
func (discardRecords) Write(b []byte) (int, error) { return len(b), nil }

// Передача полного блока xdown, включая смену эпох, без диска и сети.
func BenchmarkServiceWrite(b *testing.B) {
	var key [32]byte
	var iv [12]byte
	tx, err := newKeys(AEADAES128, key[:], iv[:])
	if err != nil {
		b.Fatal(err)
	}
	rx, err := newKeys(AEADAES128, key[:], iv[:])
	if err != nil {
		b.Fatal(err)
	}
	s := NewSession(wire.NewStream(discardRecords{}), tx, rx, Channel{Mask: provider.Down, Mode: 2, Until: ^uint64(0)})
	defer s.Close()
	data := make([]byte, wire.MaxPlain-wire.ChannelHeader)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		if e := s.Write(2, 1, data); e != nil {
			b.Fatal(e)
		}
	}
}
