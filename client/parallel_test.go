package client

import (
	"github.com/splify2/xsteer/wire"
	"testing"
	"time"
)

func TestScalePlateau(t *testing.T) {
	var p plateau
	start := time.Unix(1000, 0)
	for i := 0; i <= 30; i += 2 {
		if p.sample(start.Add(time.Duration(i)*time.Second), 1000, false) {
			t.Fatal(i)
		}
	}
	if !p.sample(start.Add(32*time.Second), 1050, false) {
		t.Fatal("не расширено")
	}
	for i := 34; i <= 40; i += 2 {
		p.sample(start.Add(time.Duration(i)*time.Second), 0, false)
	}
	if p.expanded {
		t.Fatal("не закрыты")
	}
	var c Client
	c.parallel.Store(true)
	for id := 1; id < wire.ConnsMax; id++ {
		q := &packetQueue{ch: make(chan []byte, 128)}
		q.ready.Store(true)
		c.queues[id].Store(q)
	}
	b := make([]byte, 24)
	b[0] = 0x45
	b[9] = 17
	for i := range 64 {
		b[23] = byte(i)
		c.distribute(b)
		c.distribute(b)
	}
	for id := 1; id < wire.ConnsMax; id++ {
		q := c.queues[id].Load()
		if len(q.ch) == 0 || len(q.ch)%2 != 0 {
			t.Fatal(id)
		}
		for len(q.ch) > 0 {
			if (<-q.ch)[23] != (<-q.ch)[23] {
				t.Fatal("поток разделён")
			}
		}
	}
}
