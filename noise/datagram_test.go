package noise

import (
	"bytes"
	"testing"
	"time"

	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/wire"
)

func TestDatagramWindow(t *testing.T) {
	a := &Keys{root: [32]byte{42}, kind: AEADChaCha}
	s := Session{Tx: a, Rx: a, Channel: Channel{Mask: provider.Lossless, Until: ^uint64(0)}}
	d, e := s.Datagrams()
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close()
	var p [][]byte
	for i := 0; i < datagramWindow+6; i++ {
		b, e := d.Seal([]byte{byte(i)})
		if e != nil {
			t.Fatal(e)
		}
		p = append(p, b)
	}
	bad := bytes.Clone(p[66])
	bad[0] = 255
	if _, e = d.Open(bad); e == nil {
		t.Fatal("принята подмена")
	}
	for _, i := range []int{66, 65, 68, 67, datagramWindow + 5, 6} {
		v, e := d.Open(bytes.Clone(p[i]))
		if e != nil || len(v) != 1 || v[0] != byte(i) {
			t.Fatalf("не принят %d", i)
		}
		if _, e = d.Open(p[i]); e == nil {
			t.Fatal("повтор")
		}
	}
	if _, e = d.Open(p[5]); e == nil {
		t.Fatal("слишком старый номер")
	}
}

func TestReplayWordBoundaries(t *testing.T) {
	var w replayWindow
	for n := uint64(1); n < 4*datagramWindow; n++ {
		if !w.check(n) {
			t.Fatal(n)
		}
		w.commit(n)
		if w.check(n) || w.check(0) || n > datagramWindow && w.check(n-datagramWindow+1) {
			t.Fatal(n)
		}
	}
	top := ^uint64(0)
	w.commit(top)
	if w.check(top) || !w.check(top-datagramWindow+1) || w.check(top-datagramWindow) {
		t.Fatal("перенос окна")
	}
	w.commit(top - datagramWindow + 1)
	if w.check(top - datagramWindow + 1) {
		t.Fatal("повтор на границе")
	}
}

func TestStreamReplayAtNextOffset(t *testing.T) {
	tx, rx := keysPair(t)
	var buf bytes.Buffer
	s := NewSession(wire.NewStream(&buf), tx, rx, Channel{Mask: provider.Tun, Until: ^uint64(0)})
	defer s.Close()
	if e := s.Write(1, 0, []byte{1, 2, 3}); e != nil {
		t.Fatal(e)
	}
	buf.Write(bytes.Clone(buf.Bytes()))
	if _, _, e := s.Read(); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.Read(); e != ErrAuth {
		t.Fatalf("повтор принят: %v", e)
	}
}

func TestDatagramFallbackBeforeSeal(t *testing.T) {
	root := &Keys{root: [32]byte{42}, kind: AEADChaCha}
	ch := Channel{Mask: provider.Tun, Until: ^uint64(0)}
	keys, err := deriveDatagrams(root, root, ch, 1, "xsteer/2 xtun datagram")
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Close()
	p := &TunPackets{keys: keys, legacyACK: make(chan queuedPacket, 1),
		drop: func(reason DropReason) { t.Fatalf("потерян кадр %d", reason) }}
	pkt := make([]byte, 64)
	pkt[0], pkt[3], pkt[9], pkt[32], pkt[33] = 0x45, 64, 6, 0xb0, 0x10
	if !p.Priority(pkt) || p.Priority(pkt) || keys.seq != 1 {
		t.Fatal("занятый DATAGRAM должен уступить потоку без выделения номера")
	}
	if b, err := keys.Open((<-p.legacyACK).sealed); err != nil || !bytes.Equal(b, pkt) {
		t.Fatal("первый пакет", err)
	}
	p.ackBatchUntil = time.Time{}
	if !p.Priority(pkt) || keys.seq != 2 {
		t.Fatal("не возобновлена отправка DATAGRAM")
	}
}
