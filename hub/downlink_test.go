package hub

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/wire"
	"github.com/splify2/xsteer/xlink"
)

func TestShare(t *testing.T) {
	for _, c := range []struct{ want, link, device, total, n, expected uint32 }{
		{0, 50000, 5000, 2, 1, 0}, {10000, 0, 5000, 1, 1, 0},
		{10000, 50000, 0, 3, 1, 10000}, {30000, 50000, 0, 5, 2, 10000},
		{30000, 50000, 8000, 4, 2, 4000}, {30000, 500000, 0, 4, 4, 7500},
	} {
		if v := share(c.want, c.link, c.device, c.total, c.n); v != c.expected {
			t.Errorf("%+v => %d", c, v)
		}
	}
}
func TestBrutalGuard(t *testing.T) {
	var g lossGuard
	now := time.Now()
	feed := func(loss uint32) { now = now.Add(time.Second); g.sample(now, time.Second, 1000, 250000, loss, true) }
	for range 9 {
		feed(200)
	}
	feed(150)
	for range 9 {
		feed(151)
	}
	if g.ceiling != 0 {
		t.Fatal("преждевременное снижение")
	}
	feed(151)
	if g.ceiling != 2000 || g.retry.Sub(now) != 30*time.Second {
		t.Fatal(g)
	}
	d := &downlink{guard: g}
	d.selectRate(now, 9000)
	if d.applied != 0 {
		t.Fatal("не перешёл на BBR")
	}
	d.selectRate(g.retry, 9000)
	if d.applied != 2000 {
		t.Fatal("проба превысила доставленную скорость")
	}
	d.guard.sample(g.grow, time.Second, 100, 300000, 0, true)
	d.selectRate(g.grow, 9000)
	if d.applied != 2200 {
		t.Fatal("не вернулся к росту")
	}
}
func TestReadRateReport(t *testing.T) {
	for _, classes := range []bool{false, true} {
		r := xlink.Report{}
		b := r.Encode()
		if classes {
			b = r.EncodeClasses()
		}
		header := make([]byte, wire.ChannelHeader)
		(wire.Frame{Service: 2, Op: xlink.ReportOp, ID: 1}).Put(header)
		b = append(header, b...)
		if _, _, _, e := readReport(b, classes, false); e != nil {
			t.Fatal(e)
		}
		if _, _, _, e := readReport(b, classes, true); e == nil {
			t.Fatal("нет заявки")
		}
		b = binary.BigEndian.AppendUint64(b, 77)
		req, id, serial, e := readReport(binary.BigEndian.AppendUint32(b, 50000), classes, true)
		if e != nil || serial != 77 || id != 1 || req.Delivery.Requested != 50000 {
			t.Fatal(req, id, serial, e)
		}
		if _, _, _, e = readReport(binary.BigEndian.AppendUint32(b, noise.MaxReceiveKbps+1), classes, true); e == nil {
			t.Fatal("заявка выше предела")
		}
	}
}
