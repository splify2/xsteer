package desktop

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"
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
	domain := strings.Repeat(strings.Repeat("d", 63)+".", 3) + strings.Repeat("d", 53)
	for i := range 256 {
		p.Nodes = append(p.Nodes, Node{Endpoint: fmt.Sprintf("%03d.%s.xst:65535", i, domain), Key: strings.Repeat("k", 43)})
	}
	var buf bytes.Buffer
	if err := writeMessage(&buf, Command{"start", &p}); err != nil {
		t.Fatal(err)
	}
	var cmd Command
	if err := readMessage(&buf, &cmd); err != nil || cmd.Profile == nil || len(cmd.Profile.Nodes) != 256 || cmd.Profile.Nodes[255] != p.Nodes[255] {
		t.Fatal("неполный профиль", err)
	}
}
