package client

import (
	"context"
	"testing"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/internal/qos"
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
}

func TestFlowQueues(t *testing.T) {
	var c Client
	c.opt.Conf = &conf.Conf{Provider: true, Traffic: []qos.Rule{
		{Protocol: 17, Port: 99, Class: qos.Fast},
		{Protocol: 6, Port: 80, Class: qos.Bulk},
	}}
	for id := range c.lanes {
		c.lanes[id].Store(&streamLive{out: qos.NewQueue(), classes: true})
	}
	// Весь двусторонний поток должен сохранить путь независимо от
	// выбранного хешем слота. На отдаче bulk тоже не нумеруется.
	b := make([]byte, 64)
	b[0], b[9], b[23] = 0x45, 17, 99
	for i := range 12 {
		b[21] = byte(i)
		c.enqueue(b)
	}
	b[9], b[23] = 6, 80
	for i := range 64 {
		b[21] = byte(i)
		c.enqueue(b)
		c.enqueue(b)
	}
	var total int
	for id := range c.lanes {
		q := c.lanes[id].Load().out
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		var prev byte
		count := 0
		err := q.Run(ctx, &c.qstats, func(p *qos.Packet) error {
			if p.Data()[0] != 0x45 || (id == 0) != (p.Class == qos.Fast) {
				t.Fatalf("путь %d, класс %d, заголовок %x", id, p.Class, p.Data()[0])
			}
			if id != 0 && count%2 == 1 && p.Data()[21] != prev {
				t.Fatal("поток разделён")
			}
			prev = p.Data()[21]
			count++
			return nil
		}, func() { t.Fatal("потерян срочный пакет") })
		cancel()
		if err != context.DeadlineExceeded || id == 0 && count != 12 || id != 0 && (count == 0 || count%2 != 0) {
			t.Fatal(id, count, err)
		}
		total += count
	}
	if total != 140 || c.stats.txPkts.Load() != 0 {
		t.Fatal("пакеты должны учитываться только при отправке", total)
	}
}
