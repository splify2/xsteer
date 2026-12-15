package hub

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/splify2/xsteer/wire"
	"github.com/splify2/xsteer/xlink"
)

func TestSwitchReport(t *testing.T) {
	a := netip.MustParseAddrPort("192.0.2.1:8080")
	b := netip.MustParseAddrPort("192.0.2.2:9090")
	r := xlink.Report{EntryIP: 0xc0000202, Port: 9090, Transport: 1}
	event := xlink.Switch{At: 1234567899876, Connection: 2, Reason: xlink.Loss,
		From: xlink.Route{Entry: a, Exit: a, Transport: 2, Sample: xlink.Sample{RTT: 32000, Rate: 1000, Loss: 50}},
		To:   xlink.Route{Entry: b, Exit: a, Transport: 1, Sample: xlink.Sample{RTT: 84000, Rate: 40000}}}
	header := make([]byte, wire.ChannelHeader)
	(wire.Frame{Service: 2, Op: xlink.ReportOp, ID: 77}).Put(header)
	for mask := range 16 {
		classes, receive, extended := mask&1 != 0, mask&2 != 0, mask&4 != 0
		body := r.Encode()
		if classes {
			body = r.EncodeClasses()
		}
		var serial uint64
		if mask&8 != 0 {
			serial = 99
			body = binary.BigEndian.AppendUint64(body, serial)
		}
		if extended {
			body = event.Append(body)
		}
		var rate uint32
		if receive {
			rate = 512
			body = binary.BigEndian.AppendUint32(body, rate)
		}
		got, id, version, err := readReport(append(header, body...), classes, receive)
		if err != nil || version != serial || id != 77 || got.Delivery.Requested != rate || extended != (got.Switch != nil) || extended && *got.Switch != event {
			t.Fatal(mask, got, id, version, err)
		}
	}
	for _, i := range []int{0, 12, 13, 39, 51} {
		body := event.Append(r.Encode())
		body[xlink.ReportSize+i] = 0xff
		if _, _, _, err := readReport(append(header, body...), false, false); err == nil {
			t.Fatalf("принято повреждённое событие, байт %d", i)
		}
	}
}

func TestReportHistory(t *testing.T) {
	var h Hub
	id := xlink.ID{}
	r := xlink.Report{Class: xlink.Congestion, Confidence: 80}
	a, b := netip.MustParseAddrPort("192.0.2.1:443"), netip.MustParseAddrPort("192.0.2.2:443")
	event := xlink.Switch{At: 100, Reason: xlink.Down, From: xlink.Route{Entry: a, Exit: a, Transport: 2}, To: xlink.Route{Entry: b, Exit: b, Transport: 1}}
	r.Switch = &event
	for range 4 {
		h.paths.book.Update(time.Now(), id, 0, r)
	}
	for _, v := range h.PathStatus() {
		if v.Class == xlink.Congestion || v.Confidence != 0 {
			t.Fatal("одиночный пик из старого клиента", v)
		}
	}
	raw, err := h.statusJSON()
	if err != nil || bytes.Count(raw, []byte(`"Reason":"unavailable"`)) != 2 || !bytes.Contains(raw, []byte(`"switches"`)) {
		t.Fatal(string(raw), err)
	}
	if got := h.paths.book.History()[id]; len(got) != 1 || got[0] != event {
		t.Fatal(got)
	}
}
