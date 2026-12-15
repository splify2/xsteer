package noise

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/splify2/xsteer/internal/qos"
	"github.com/splify2/xsteer/wire"
)

// Один проход включает 8 готовых пакетов xtun, очередь, эпохи и AES-GCM.
// У получателя нет сокета. Сравнение изолирует стоимость объединения записей.
func BenchmarkQueuedWrite(b *testing.B) {
	for _, size := range []int{64, 1200} {
		for _, batch := range []bool{false, true} {
			b.Run(fmt.Sprintf("%d/batch=%t", size, batch), func(b *testing.B) {
				tx, err := newKeys(AEADAES128, make([]byte, 32), make([]byte, 12))
				if err != nil {
					b.Fatal(err)
				}
				defer tx.Close()
				tx.EnableEpochs()
				st := wire.NewStream(discardRecords{})
				st.Until = ^uint64(0)
				scratch := make([]byte, wire.HdrRoom+wire.MaxRecord)
				q, counters := qos.NewQueue(), new(qos.Counters)
				done := errors.New("готово")
				packet := make([]byte, size)
				packet[0] = 0x45
				writes, left := 0, 0
				send := func(p *qos.Packet) error {
					row, n, count, _ := q.StreamRecord(p, scratch, batch)
					if err := tx.WriteTun(st, row, n); err != nil {
						return err
					}
					writes++
					left -= count
					if left == 0 {
						return done
					}
					return nil
				}
				b.SetBytes(int64(size * 8))
				b.ReportAllocs()
				for b.Loop() {
					left = 8
					for range 8 {
						if !q.Push(packet, qos.Decision{Class: qos.Normal}) {
							b.Fatal("очередь")
						}
					}
					if err := q.Run(b.Context(), counters, send, nil); err != done {
						b.Fatal(err)
					}
				}
				b.ReportMetric(float64(writes)/float64(b.N), "writes/op")
			})
		}
	}
}

type recordSink struct {
	bytes.Buffer
	writes int
}

func (s *recordSink) Write(b []byte) (int, error) {
	s.writes++
	return s.Buffer.Write(b)
}

// Проверяем побайтовое равенство с поштучной отправкой, в том числе
// смещения для следующей записи и границу между 07 и обычным IPv4.
func TestOrderedWrites(t *testing.T) {
	var want, got recordSink
	write := func(dst *recordSink, series bool) {
		tx, err := newKeys(AEADAES128, make([]byte, 32), make([]byte, 12))
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Close()
		tx.EnableEpochs()
		st := wire.NewStream(dst)
		st.Until = ^uint64(0)
		q := qos.NewQueue()
		for i := range 10 {
			b := make([]byte, 1439)
			b[0], b[9], b[40] = 0x45, 6, byte(i)
			d := qos.Decision{Class: qos.Bulk}
			if i < 9 {
				d.Flow = 1
				d.Seq = uint32(i + 1)
			}
			if !q.Push(b, d) {
				t.Fatal(i)
			}
		}
		left := 10
		scratch := make([]byte, wire.HdrRoom+wire.MaxRecord)
		stop := errors.New("готово")
		err = q.Run(t.Context(), new(qos.Counters), func(p *qos.Packet) error {
			if series && p.Data()[0] == qos.Ordered {
				n, total, e := tx.WriteOrdered(st, q, p, scratch)
				if e != nil {
					return e
				}
				if n != min(5, left-1) || total != n*(1439+9) {
					t.Fatal(n, total, left)
				}
				left -= n
			} else {
				row, size := p.Record()
				if err := tx.WriteTun(st, row, size); err != nil {
					return err
				}
				left--
			}
			if left == 0 {
				return stop
			}
			return nil
		}, nil)
		if err != stop || st.TxNext() != uint64(dst.Len()+1) {
			t.Fatal(err, st.TxNext(), dst.Len())
		}
	}
	write(&want, false)
	write(&got, true)
	if want.writes != 10 || got.writes != 3 {
		t.Fatal(want.writes, got.writes)
	}
	if !bytes.Equal(want.Bytes(), got.Bytes()) {
		t.Fatal("записи различаются")
	}
}
