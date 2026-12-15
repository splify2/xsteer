package noise

import (
	"bytes"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/splify2/xsteer/internal/qos"
	"github.com/splify2/xsteer/provider"
)

type lossyQUIC struct{ net.Conn }

func (lossyQUIC) DatagramLoss() uint32 { return 10 }

func TestACKFallbackDuringFEC(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key := &Keys{root: [32]byte{42}, kind: AEADChaCha}
		ch := Channel{Mask: provider.Tun, Until: ^uint64(0)}
		keys, err := deriveDatagrams(key, key, ch, 1, "xsteer/2 xtun datagram")
		if err != nil {
			t.Fatal(err)
		}
		defer keys.Close()
		p := &TunPackets{
			nc: lossyQUIC{}, keys: keys, fec: true,
			high: make(chan queuedPacket, 16), legacyACK: make(chan queuedPacket, 4),
			drop: func(reason DropReason) { t.Fatal(reason) },
		}
		ack := make([]byte, 40)
		ack[0], ack[3], ack[9], ack[32], ack[33] = 0x45, 40, 6, 0x50, 0x10
		game := make([]byte, 128)
		game[0], game[3], game[9], game[25] = 0x45, 128, 17, 108
		for range 4 {
			if !p.Priority(ack) || !p.Priority(game) {
				t.Fatal("ранний переход на поток")
			}
		}
		if p.Priority(ack) || len(p.high) != 5 || len(p.legacyACK) != 4 {
			t.Fatal("серия ACK занимает срочную очередь или меняет группу FEC")
		}
		var burst int
		for i := range 9 {
			q, ok := p.next(t.Context(), &burst)
			body, err := keys.Open(q.sealed)
			if !ok || err != nil {
				t.Fatal(err)
			}
			if i < 5 {
				if body[0] != qos.Repair || body[5] != byte(i) || body[6] != 4 {
					t.Fatal("ожидалась группа 4+1", i)
				}
			} else if !bytes.Equal(body, ack) {
				t.Fatal("ACK должен идти без FEC")
			}
		}
		time.Sleep(49 * time.Millisecond)
		if p.Priority(ack) {
			t.Fatal("срок ещё не истёк")
		}
		time.Sleep(time.Millisecond)
		if !p.Priority(ack) || len(p.legacyACK) != 1 {
			t.Fatal("ACK не вернулся в DATAGRAM")
		}
	})
}
