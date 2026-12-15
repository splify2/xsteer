package noise

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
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
		send(0, false)
		if !p.Available() || len(w.data) != 0 {
			t.Fatal("поток не должен блокировать DATAGRAM или расходовать номер")
		}
		p.path.measured.Store(11)
		send(0, true)
		if len(w.data) != 1 || len(w.data[0]) != 1241 {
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
			send(1, true) // 1250 не влезает, 1241 проходит
			if len(w.data) != 1 || len(w.data[0]) != 1241 {
				t.Fatal(w.data)
			}
			w.data = nil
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

func TestXLossSeedBulk(t *testing.T) {
	w := &packetWire{limit: 1250}
	p := testWide(t, w)
	other := testWide(t, &packetWire{})
	p.path.peerIP = netip.MustParseAddr("192.0.2.1")
	other.path.peerIP = netip.MustParseAddr("192.0.2.2")
	other.path.measured.Store(11)
	p.SeedBulk(other)
	if p.SharedPath(other) || !p.path.initialUntil.IsZero() {
		t.Fatal("перенос оценки на другой адрес")
	}
	other.path.peerIP = p.path.peerIP
	other.path.measured.Store(1)
	p.SeedBulk(other)
	if !p.SharedPath(other) || !p.path.initialUntil.IsZero() {
		t.Fatal("лишняя защита чистого пути")
	}
	other.path.measured.Store(11)
	other.path.blocked.Store(true)
	p.SeedBulk(other)
	if !p.path.initialUntil.IsZero() {
		t.Fatal("перенос оценки недоступного соединения")
	}
	other.path.blocked.Store(false)
	p.SeedBulk(other)
	if time.Until(p.path.initialUntil) <= 0 || p.path.measured.Load() != 0 {
		t.Fatal("нет начальной защиты или изменён собственный отчёт")
	}
	b := make([]byte, 1200)
	b[0], b[9] = 0x45, 6
	binary.BigEndian.PutUint16(b[2:], 1200)
	pkt := &qos.Packet{Class: qos.Bulk}
	for range 15 {
		if !p.sendData(pkt, b) {
			t.Fatal("не отправлен оригинал")
		}
	}
	if len(w.data) != 18 {
		t.Fatal("нет группы 15+3")
	}
	p.path.measured.Store(1)
	if p.sendData(pkt, b) || len(w.data) != 18 || !p.path.initialUntil.IsZero() {
		t.Fatal("не учтена собственная оценка")
	}
}

type sampledWire struct {
	*packetWire
	loss uint32
}

func (w *sampledWire) BulkLoss() uint32 { return w.loss }

func TestXLossSparseSeed(t *testing.T) {
	p := testWide(t, &packetWire{})
	other := testWide(t, &packetWire{})
	other.nc = &sampledWire{packetWire: other.nc.(*packetWire)}
	p.path.peerIP = netip.MustParseAddr("192.0.2.1")
	other.path.peerIP = p.path.peerIP
	other.path.measured.Store(11)
	p.SeedBulk(other)
	if p.bulkLoss() != 0 {
		t.Fatal("одного старого эха недостаточно")
	}
	other.Loss.Store(5)
	p.SeedBulk(other)
	if p.bulkLoss() != 3 {
		t.Fatal("нет защиты по двум измерениям соседа")
	}
}

func TestXLossCleanUDP(t *testing.T) {
	w := &packetWire{limit: 1232}
	p := testWide(t, w)
	b := make([]byte, 1200)
	b[0], b[9] = 0x45, 17
	binary.BigEndian.PutUint16(b[2:], 1200)
	if !p.sendData(&qos.Packet{Class: qos.Normal}, b) || len(w.data) != 1 || len(w.data[0]) != 1232 {
		t.Fatal("обычный UDP потерял DATAGRAM")
	}
}

func TestXLossAdaptiveBatch(t *testing.T) {
	for _, class := range []qos.Class{qos.Normal, qos.Bulk} {
		w := &sampledWire{packetWire: &packetWire{limit: 1250}}
		p := testWide(t, w.packetWire)
		p.nc = w
		p.Loss.Store(50) // xlink включает также обратное направление
		p.path.measured.Store(31)
		q := p.Queue()
		scratch := make([]byte, wire.HdrRoom+wire.MaxRecord)
		ip := make([]byte, 1200)
		ip[0], ip[9] = 0x45, 6
		binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)))
		send := func(n int, datagram bool) {
			t.Helper()
			for i := range n {
				ip[4] = byte(i)
				if !q.Push(ip, qos.Decision{Class: class, Flow: 1}) {
					t.Fatal("нет места в очереди")
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			q.Run(ctx, p.counters, func(pkt *qos.Packet) error {
				cancel()
				row, size, count, payload := p.Record(q, pkt, scratch, true)
				if pkt.Datagram != datagram || count != n || payload != n*len(ip) {
					t.Fatal(class, pkt.Datagram, count, payload)
				}
				if !datagram {
					i := 0
					if !wire.BatchIter(row[wire.HdrRoom:wire.HdrRoom+size], func(b []byte) {
						if b[4] != byte(i) {
							t.Fatal("нарушен порядок")
						}
						i++
					}) || i != n {
						t.Fatal("нет пачки потока")
					}
				}
				return nil
			}, func() { t.Fatal("сброс") })
		}
		send(6, false)
		w.loss = 3
		send(1, true)
		w.loss = 0
		for range 7 {
			send(1, true)
		}
		send(6, false)
		if len(w.data) != 11 || !p.Available() || !p.path.bulk.Idle() {
			t.Fatal("не завершена группа 8+3")
		}
		for i, data := range w.data {
			if binary.BigEndian.Uint64(data) != uint64(i+1) {
				t.Fatal("разрыв номеров")
			}
		}
	}
}
