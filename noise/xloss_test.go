package noise

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/splify2/xsteer/internal/qos"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/wire"
)

func TestXLossNegotiation(t *testing.T) {
	host, device := [32]byte{7}, [32]byte{9}
	pub, err := pubOf(host)
	if err != nil {
		t.Fatal(err)
	}
	for flags := range 16 {
		c := HS{Provider: true, TunDatagrams: true, ClassFlag: FlagClasses, XLoss: flags&1 != 0}
		h := HS{Provider: true, TunDatagrams: flags&2 != 0, XLoss: flags&4 != 0}
		hello, err := c.ClientHello(device, pub, "localhost", 1420, 0, true, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err = h.ServerRead(host, hello, nil); err != nil {
			t.Fatal(err)
		}
		if h.Peer.Flags != 0xb8|byte(flags&1)<<6 {
			t.Fatalf("msg1 %x", h.Peer.Flags)
		}
		h.PathFlag = FlagPath
		if flags&8 != 0 {
			h.ClassFlag = FlagClasses
		}
		reply, st, sr, err := h.ServerWrite(1420)
		if err != nil {
			t.Fatal(err)
		}
		ct, cr, _, err := c.ClientFinish(reply)
		if err != nil {
			t.Fatal(err)
		}
		mtu := uint16(1420)
		if flags == 15 {
			mtu = 1200
		}
		if c.Peer.MTU != mtu || c.XLoss != (flags == 15) || h.XLoss != c.XLoss || c.Peer.Flags&FlagPath == 0 {
			t.Fatal(flags, c.XLoss, h.XLoss, c.Peer)
		}
		st.Close()
		sr.Close()
		ct.Close()
		cr.Close()
		h.Wipe()
		c.Wipe()
	}
}

type packetWire struct {
	net.Conn
	limit int
	data  [][]byte
}

func (w *packetWire) SendDatagram(b []byte) error {
	if len(b) > w.limit {
		return errors.New("PMTU")
	}
	w.data = append(w.data, bytes.Clone(b))
	return nil
}
func (w *packetWire) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func testWide(t *testing.T, w *packetWire) *TunPackets {
	t.Helper()
	root := &Keys{root: [32]byte{42}, kind: AEADChaCha}
	keys, err := deriveDatagrams(root, root, Channel{Mask: provider.Tun, Until: ^uint64(0)}, 1, "xsteer/2 xtun datagram")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Close)
	keys.wide = true
	return &TunPackets{nc: w, keys: keys, client: true, counters: new(qos.Counters), high: make(chan queuedPacket, 16), drop: func(r DropReason) { t.Error("сброс", r) }}
}

func TestXLossPath(t *testing.T) {
	w := &packetWire{limit: 1243}
	p := testWide(t, w)
	b := make([]byte, 1200)
	b[0], b[9] = 0x45, 6
	binary.BigEndian.PutUint16(b[2:], 1200)
	for _, class := range []qos.Class{qos.Normal, qos.Bulk} {
		send := func(seq uint32, want bool) {
			t.Helper()
			q := p.Queue()
			if !q.Push(b, qos.Decision{Class: class, Seq: seq, Flow: 7}) {
				t.Fatal("очередь")
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			q.Run(ctx, p.counters, func(pkt *qos.Packet) error {
				defer cancel()
				row, n, _, _ := p.Record(q, pkt, nil, false)
				if pkt.Datagram != want || !want && !bytes.Equal(row[wire.HdrRoom:wire.HdrRoom+n], b) {
					t.Fatal("неверный путь")
				}
				return nil
			}, func() { t.Fatal("сброс") })
		}
		send(0, true)
		if len(w.data) != 1 || len(w.data[0]) != 1232 {
			t.Fatal(len(w.data))
		}
		delivered := 0
		p.receive(w.data[0], func(ip []byte) {
			if !bytes.Equal(ip, b) {
				t.Error("искажение")
			}
			delivered++
		})
		if delivered != 1 {
			t.Fatal(delivered)
		}
		w.data = nil
		if class == qos.Bulk {
			p.path.measured.Store(11)
			send(1, true) // 1250 не влезает, 1241 проходит
			if len(w.data) != 1 || len(w.data[0]) != 1241 {
				t.Fatal(w.data)
			}
			w.data = nil
			p.path.measured.Store(0)
		}
		w.limit = 1200
		send(0, false)
		w.limit = 1243
		send(0, false)
		if len(w.data) != 0 || p.Available() {
			t.Fatal("ожидание эха")
		}
		id := p.path.probe.Add(1)
		echo := []byte{10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
		binary.BigEndian.PutUint64(echo[1:], id)
		p.control(echo)
		if !p.Available() {
			t.Fatal("не восстановлен DATAGRAM")
		}
	}
}
func TestXLossReport(t *testing.T) {
	var w replayWindow
	var d datagramPath
	now := time.Unix(1, 0)
	w.commit(1)
	if d.observe(&w, now) != 0 {
		t.Fatal("нет измерения")
	}
	for n := uint64(2); n <= 401; n++ {
		if n == 12 || n == 13 || n == 14 || n == 21 {
			continue
		}
		w.commit(n)
		d.delivered++
	}
	w.commit(21)
	d.delivered++
	if got := d.observe(&w, now.Add(time.Second)); got != 11 {
		t.Fatal("ожидалось 3 пропуска из 300", got)
	}
}
