package desktop

import (
	"bytes"
	"context"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/splify2/xsteer/client"
)

func TestУправление(t *testing.T) {
	p := local(t, false).p
	c := NewController(func(ctx context.Context, p Profile, c *Controller) error {
		for i := range 110 {
			c.Logf("событие %d", i)
		}
		<-ctx.Done()
		return ctx.Err()
	})
	var buf bytes.Buffer
	if e := writeMessage(&buf, Command{"start", &p}); e != nil {
		t.Fatal(e)
	}
	var cmd Command
	if e := readMessage(&buf, &cmd); e != nil {
		t.Fatal(e)
	}
	st := c.Handle(t.Context(), cmd)
	if !st.Active || c.Handle(t.Context(), cmd).Error == "" {
		t.Fatal(st)
	}
	select {
	case <-c.Stop():
	case <-time.After(time.Second):
		t.Fatal("служба зависла")
	}
	st = c.Snapshot()
	if st.Active || len(st.Log) != 80 || st.Error != "" {
		t.Fatal(st)
	}
	if e := writeMessage(&buf, st); e != nil || strings.Contains(buf.String(), "PrivateKey") {
		t.Fatal(e)
	}
	if readMessage(bytes.NewReader(binary.BigEndian.AppendUint32(nil, frameLimit+1)), &cmd) == nil {
		t.Fatal("длина")
	}
	if c.Handle(t.Context(), Command{Action: "other"}).Error == "" {
		t.Fatal("лишняя команда")
	}
}

func TestFullProfileMessage(t *testing.T) {
	p := Profile{Config: strings.Repeat("x", 65533), Selected: 255}
	for i := range 256 {
		p.Nodes = append(p.Nodes, Node{Endpoint: strings.Repeat("n", 253), Key: strings.Repeat("a", 42) + string(rune('a'+i%26))})
	}
	var b bytes.Buffer
	if e := writeMessage(&b, Command{"start", &p}); e != nil {
		t.Fatal(e)
	}
	var cmd Command
	if e := readMessage(&b, &cmd); e != nil || cmd.Profile == nil || len(cmd.Profile.Nodes) != 256 || cmd.Profile.Selected != 255 {
		t.Fatal(e)
	}
}

func TestXlinkRelay(t *testing.T) {
	path := client.PathStatus{Entry: "192.0.2.1:443", Summary: "Через входную ноду"}
	path.Local.RTT = 41000
	for action := range uint32(4) {
		path.Local.Action = action
		s := pathState(path)
		if (s.Relay != "") != (action == 2) || (s.Reroute != "") != (action != 0) || s.RTTUS != 41000 {
			t.Fatal(action, s)
		}
	}
}
