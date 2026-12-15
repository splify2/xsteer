package client

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/splify2/xsteer/noise"
)

func TestRenewalTime(t *testing.T) {
	now := time.Unix(1000, 0)
	for end, want := range map[uint64]time.Duration{1000: 0, 1020: 5 * time.Second, 1100: 85 * time.Second, 2000: 2 * time.Minute, ^uint64(0): 2 * time.Minute} {
		if got := rekeyDelay(now, end, 0); got != want {
			t.Errorf("%d: %s", end, got)
		}
	}
}

func TestRoamRequiresFreshResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := new(Client)
		live := &streamLive{roam: make(chan struct{}, 1), packets: &noise.TunPackets{}}
		c.lanes[0].Store(live)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go c.watchStreamNet(ctx, cancel, 0, c.netChanged())
		c.bumpNet(true)
		synctest.Wait()
		select {
		case <-live.roam:
		default:
			t.Fatal("нет пробы")
		}
		time.Sleep(time.Millisecond)
		live.rx.Store(nowMS())
		time.Sleep(time.Second)
		synctest.Wait()
		if ctx.Err() != nil {
			t.Fatal("живой путь снят")
		}
		c.bumpNet(true)
		synctest.Wait()
		time.Sleep(time.Second)
		synctest.Wait()
		if ctx.Err() == nil {
			t.Fatal("нет повторного набора")
		}
	})
}
