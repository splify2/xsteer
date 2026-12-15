package transport

import (
	"testing"

	cc "github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
)

type pathObserver struct {
	cc.CongestionControlEx
	loss, ack int
}

func (p *pathObserver) OnCongestionEvent(_ cc.PacketNumber, _ cc.ByteCount, _ cc.ByteCount) { p.loss++ }
func (p *pathObserver) OnPacketAcked(_ cc.PacketNumber, _ cc.ByteCount, _ cc.ByteCount, _ monotime.Time) {
	p.ack++
}

func TestPathLossCounters(t *testing.T) {
	var c conn
	for i := range 2 {
		observer := new(pathObserver)
		s := countedSender{CongestionControlEx: observer, lost: &c.lost}
		if i != 0 {
			s.acked = &c.acked
		}
		s.OnCongestionEvent(1, 0, 5000)
		s.OnCongestionEvent(2, 1200, 5000)
		s.OnPacketAcked(3, 1200, 3800, 0)
		if c.lost.Load() != uint64(i+1) || c.AckedBytes() != uint64(1200*i) || observer.loss != 2 || observer.ack != 1 {
			t.Fatal(c.lost.Load(), c.AckedBytes(), observer.loss, observer.ack)
		}
	}
}
