package noise

import (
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
