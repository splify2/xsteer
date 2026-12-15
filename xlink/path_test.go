package xlink

import (
	"crypto/ed25519"
	"crypto/rand"

	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/splify2/xsteer/provider"
)

func TestModel(t *testing.T) {
	for i, name := range []string{"полка", "перегрузка", "процессор", "занятый_хаб", "поток_приложения", "ёмкость_неизвестна", "лимит"} {
		t.Run(name, func(t *testing.T) {
			a := Capacity{CPU: 92000, Limit: 90000}
			b := a
			switch i {
			case 2:
				a.CPU = 8200
			case 3:
				b.Busy = 82000
			case 5:
				b.Limit = 0
			case 6:
				a.Limit = 8100
			}
			m := Meter{}
			var ack uint64
			now := time.Now()
			stats := Counters{}
			var r Report
			for j := 0; j < 32; j++ {
				stats.Sent += 1400
				if i != 4 && j%2 == 1 {
					stats.Lost++
				}
				stats.RTT = 20000 + uint32(j)*30
				if i == 1 {
					stats.RTT = 20000 + uint32(j)*4000
				}
				if i == 1 && j%2 == 1 {
					ack += 1100000
				} else {
					ack += 2000000
				}
				r = m.Measure(now, ack, 0, stats)
				now = now.Add(2 * time.Second)
				r.Class, r.Confidence, r.Shelf = m.PushAt(now, Sample{r.Rate, r.RTT, r.Loss}, a, b)
				if j < 7 && (m.Candidate || r.Class == Plateau) {
					t.Fatal("ранняя реакция", j, r)
				}
			}
			if want := []uint32{Plateau, Congestion, Endpoint, Endpoint, Unknown, Unknown, Endpoint}[i]; r.Class != want {
				t.Fatal(r)
			}
			if i != 0 {
				return
			}
			if r.Shelf != 8000 || r.Confidence != 80 {
				t.Fatal(r)
			}
			for i := 0; i < 3; i++ {
				k, _, _ := m.PushAt(now.Add(time.Duration(i)*2*time.Second), Sample{}, a, b)
				if (k == Plateau) != (i < 2) {
					t.Fatal("гистерезис", i, k)
				}
			}
		})
	}
}
func TestChoose(t *testing.T) {
	tcp := Path{Transport: 1}
	quic := Path{Transport: 2}
	via := Path{Transport: 1, Key: [32]byte{7}}
	base := Quality{8000, 20000}
	n := 0
	measure := func(p Path) (Quality, error) {
		n++
		switch p {
		case quic:
			return Quality{60000, 30000}, nil
		case via:
			return Quality{70000, 180000}, nil
		case tcp:
			return Quality{59000, 20000}, nil
		}
		return Quality{}, errors.New("нет ответа")
	}
	paths := []Path{via, quic, {}, {}}
	if p, _, ok := Choose(tcp, paths, base, true, false, 0, measure); !ok || p != quic || n != 3 {
		t.Fatal(p, n)
	}
	if _, _, ok := Choose(tcp, paths, base, false, false, 0, measure); ok {
		t.Fatal("свободный канал принят за полку")
	}
	if p, _, ok := Choose(quic, []Path{tcp}, Quality{60000, 30000}, false, true, 8000, measure); !ok || p != tcp {
		t.Fatal("нет возврата")
	}
	if Better(Quality{8400, 20000}, base, false, 0) || Better(base, base, true, 8000) {
		t.Fatal("нет гистерезиса")
	}
}
func TestDirectory(t *testing.T) {
	root, sk, _ := ed25519.GenerateKey(rand.Reader)
	trust := provider.Trust{Root: [32]byte(root)}
	key := [32]byte{9}
	node := Node{Key: key, Modes: 3, Addr: netip.MustParseAddrPort("192.0.2.1:443")}
	d := Directory{Start: 1, End: 100, Nodes: []Node{node}}
	b, e := d.Sign(sk)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Verify(b, trust, 100); e == nil {
		t.Fatal("просроченный список")
	}
	if _, e = Verify(b, trust, 0); e == nil {
		t.Fatal("ранний список")
	}
	for i := range b {
		b[i] ^= 1
		if _, e = Verify(b, trust, 9); e == nil {
			t.Fatal("подмена", i)
		}
		b[i] ^= 1
	}
	trust.Revoked = [][32]byte{key}
	list, e := Verify(b, trust, 9)
	if e != nil || len(list.Nodes) != 0 {
		t.Fatal("отзыв", e, list)
	}
	d.Nodes = append(d.Nodes, node)
	if _, e = d.Sign(sk); e == nil {
		t.Fatal("дубль")
	}
}
func TestBook(t *testing.T) {
	var b Book
	now := time.Now()
	a, c := ID{Conn: 1}, ID{Conn: 2}
	b.Update(now, a, 85000, Report{})
	peak, busy := b.Update(now, c, 8000, Report{})
	if peak != 93000 || busy != 85000 {
		t.Fatal(peak, busy)
	}
	peak, busy = b.Update(now.Add(10*time.Second), c, 8000, Report{})
	if peak != 93000 || busy != 0 {
		t.Fatal(peak, busy)
	}
	peak, _ = b.Update(now.Add(6*time.Minute), c, 8000, Report{})
	if peak != 8000 {
		t.Fatal("устаревшая оценка", peak)
	}
}
func TestFrame(t *testing.T) {
	want := Report{Received: 1 << 50, Rate: 1000, Action: 1, Confidence: 80}
	b := want.Encode()
	if got, ok := Decode(b); !ok || got != want {
		t.Fatal(got)
	}
	for i := 0; i < len(b); i++ {
		if _, ok := Decode(b[:i]); ok {
			t.Fatal(i)
		}
	}
	b[40] = 1
	if _, ok := Decode(b); ok {
		t.Fatal("неизвестный класс")
	}
}

func TestLiveQuality(t *testing.T) {
	root, sk, _ := ed25519.GenerateKey(rand.Reader)
	a, b := [32]byte{1}, [32]byte{2}
	d := Directory{Start: 1, End: 100, Nodes: []Node{
		{Key: a, Addr: netip.MustParseAddrPort("192.0.2.1:443"), Modes: 1},
		{Key: b, Addr: netip.MustParseAddrPort("192.0.2.2:443"), Modes: 2, Rate: 90000, RTT: 12000},
	}}
	trust := provider.Trust{Root: [32]byte(root), Revoked: [][32]byte{a}}
	raw, e := d.Sign(sk)
	if e != nil {
		t.Fatal(e)
	}
	w := UpdateDirectory(raw, map[ID]Report{{Key: a}: {Rate: 1, RTT: 1}, {Key: b, Conn: 1}: {Rate: 51000, RTT: 23000}})
	got, e := ReadDirectory(w, trust, 9)
	if e != nil || len(got.Nodes) != 1 || got.Nodes[0].Key != b || got.Nodes[0].Rate != 51000 || got.Nodes[0].RTT != 23000 {
		t.Fatal(got, e)
	}
	for i := 0; i < len(w); i++ {
		if _, e = ReadDirectory(w[:i], trust, 9); e == nil {
			t.Fatal("неполный ответ", i)
		}
	}
	w[6+20+48+32] ^= 1
	if _, e = ReadDirectory(w, trust, 9); e == nil {
		t.Fatal("изменённый адрес")
	}
}

func TestNamedDirectory(t *testing.T) {
	pub, k, _ := ed25519.GenerateKey(nil)
	d := Directory{Start: 1, End: 10}
	for i := range MaxNodes {
		d.Nodes = append(d.Nodes, Node{Name: fmt.Sprintf("n%d.domain.xst", i), Key: [32]byte{1, byte(i)}, Modes: 3, Addr: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(i+1)), IPv6: [16]byte{0xfd, byte(i)}})
	}
	b, e := d.Sign(k)
	if e != nil {
		t.Fatal(e)
	}
	trust := provider.Trust{Root: [32]byte(pub)}
	got, e := Verify(b, trust, 2)
	if e != nil || len(got.Nodes) != 256 || got.Nodes[255] != d.Nodes[255] {
		t.Fatal(e)
	}
	b[64] ^= 1
	if _, e = Verify(b, trust, 2); e == nil {
		t.Fatal("подмена")
	}
	d.Nodes[1].Name = d.Nodes[0].Name
	if _, e = d.Sign(k); e == nil {
		t.Fatal("повтор имени")
	}
}
func TestAssembly(t *testing.T) {
	var a Assembly
	raw := make([]byte, DirectoryMax)
	for i := range raw {
		raw[i] = byte(i)
	}
	if a.Add(Fragment(raw, 1)) != nil {
		t.Fatal("нет начала")
	}
	for i := uint32(0); i < uint32((len(raw)+7999)/8000); i++ {
		b := a.Add(Fragment(raw, i))
		if int(i+1)*8000 < len(raw) && b != nil || int(i+1)*8000 >= len(raw) && string(b) != string(raw) {
			t.Fatal(i)
		}
	}
}

func TestBookWindow(t *testing.T) {
	var book Book
	start := time.Now()
	samples := map[ID]struct {
		at   time.Time
		rate uint32
	}{}
	for i := range 4000 {
		now := start.Add(time.Duration(i) * 100 * time.Millisecond)
		id := ID{Conn: i * i % 97}
		rate := uint32(i % 101)
		samples[id] = struct {
			at   time.Time
			rate uint32
		}{now, rate}
		var expected uint32
		for k, v := range samples {
			if k != id && now.Sub(v.at) < 6*time.Second {
				expected += v.rate
			}
		}
		if _, busy := book.Update(now, id, rate, Report{}); busy != expected {
			t.Fatalf("отчёт %d, занято %d вместо %d", i, busy, expected)
		}
	}
	if book.order.Len() != len(samples) {
		t.Fatal("дубли")
	}
	book.Update(start.Add(time.Hour), ID{}, 1, Report{})
	if book.order.Len() != 1 || book.sum != 1 {
		t.Fatal("просроченные отчёты")
	}
}

func TestSNIList(t *testing.T) {
	for _, bad := range []string{"", "one", "192.0.2.14", "2001:db8::1", "a.xst", "*.example", "010.1.1.1", "bad:80", "1..2", "a_b", "-aa", "1.2.3.400", "fe80::1%eth0"} {
		if ValidSNI([]string{bad}) {
			t.Errorf("принято %q", bad)
		}
	}
	if !ValidSNI([]string{"example.org", "ya.hui"}) || ValidSNI([]string{"a.b", "a.b"}) {
		t.Fatal("список")
	}
}

func TestReportClasses(t *testing.T) {
	var r Report
	r.Classes.Fast, r.Classes.Before, r.Classes.After, r.Classes.Recovered = 7, 10, 3, 7
	b := r.EncodeClasses()
	if got, ok := DecodeClasses(b); !ok || got.Classes != r.Classes || len(b) != 116 {
		t.Fatal(got, ok)
	}
	if _, ok := DecodeClasses(b[:ReportSize]); ok {
		t.Fatal("усечение")
	}
	b[99] ^= 1
	if _, ok := DecodeClasses(b); ok {
		t.Fatal("потери не сходятся")
	}
}
