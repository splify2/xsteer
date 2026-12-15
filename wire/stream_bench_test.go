package wire

import (
	"bytes"
	"fmt"
	"testing"
)

// Циклический источник имитирует последовательные чтения из сокета.
// Размер чтения может не совпадать с границей записи.
type recordSource struct {
	*bytes.Reader
	data []byte
}

func (s *recordSource) Read(p []byte) (int, error) {
	if s.Len() == 0 {
		s.Reset(s.data)
	}
	return s.Reader.Read(p)
}

func (s *recordSource) Write(b []byte) (int, error) { return len(b), nil }

func BenchmarkReadRecord(b *testing.B) {
	for _, size := range []int{64, 1200, MaxPlain - ChannelHeader} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			body := size + ChannelHeader + Tag
			rec := make([]byte, RecHdr+body)
			if err := RecBuild(rec, body); err != nil {
				b.Fatal(err)
			}
			data := bytes.Repeat(rec, 1+(256<<10)/len(rec))
			s := NewStream(&recordSource{bytes.NewReader(data), data})
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				p, h, _, err := s.ReadRecord()
				if err != nil || len(p) != body || h[0] != recType {
					b.Fatal(err)
				}
			}
		})
	}
}
