package client

import (
	"context"
	"testing"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/link"
)

func TestLossReportRace(t *testing.T) {
	c := &Client{opt: Options{Conf: &conf.Conf{Peers: []conf.Peer{{}}}}}
	s := &sess{conn: &link.Conn{}, lastReport: nowMS()}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for seq := uint32(0); ctx.Err() == nil; seq += 32 {
			s.reasm.Feed(seq, 0, []byte{0x17, 3, 3, 0, 80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
		}
	}()
	if e := c.timeLoop(ctx, 1, s, nil, ""); e != nil {
		t.Fatal(e)
	}
	<-done
}
