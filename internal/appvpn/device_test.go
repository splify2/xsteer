package appvpn

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/splify2/xsteer/tun"
)

func TestСмешаннаяПачка(t *testing.T) {
	d := newDevice(nil, vpn)
	var states []bool
	d.guard = func(up bool) error { states = append(states, up); return nil }
	d.fail = func(e error) { t.Fatal(e) }
	d.StreamState(1400)
	k := Key{local, remote, UDP}
	direct := Key{local, remote, TCP}
	now := time.Now()
	d.table.Observe(Event{Key: k}, Tunnel, now)
	d.table.Observe(Event{Key: direct}, Direct, now)
	in := packet(k, 128)
	out := packet(direct, 80)
	var b batch
	b.data = append(append(append(b.data, in...), out...), in...)
	b.length = uint32(len(b.data))
	for i := 0; i < 3; i++ {
		b.addrs[i] = incoming(Interface{uint32(i + 1), 0}, UDP)
	}
	injections := 0
	d.send = func(b *batch, n, count int) error {
		if count == 0 {
			return nil
		}
		injections++
		switch injections {
		case 1:
			if count != 1 || !bytes.Equal(b.data[:n], out) || b.addrs[0].iface().Index != 2 {
				t.Fatal("прямой выход")
			}
		case 2:
			if count != 2 || n != 180 || b.addrs[1].iface().Index != 3 {
				t.Fatal("обратный путь")
			}
		default:
			t.Fatal("лишняя отправка")
		}
		return nil
	}
	if e := d.dispatch(&b, 3, nil, nil); e != nil {
		t.Fatal(e)
	}
	var buf [1400]byte
	if ready, _ := d.WaitRead(time.Millisecond); !ready {
		t.Fatal("очередь")
	}
	n, err := d.Read(buf[:])
	tx, ok := Parse(buf[:n])
	if err != nil || !ok || tx.Local.Addr() != vpn {
		t.Fatal(tx)
	}
	for range 2 {
		if _, e := d.Write(packet(Key{remote, tx.Local, UDP}, 90)); e != nil {
			t.Fatal(e)
		}
	}
	if d.Flush() != nil || injections != 2 {
		t.Fatal(injections)
	}
	d.StreamState(0)
	d.StreamState(1300)
	if _, e := d.Read(buf[:]); !errors.Is(e, tun.ErrAgain) || len(states) != 3 || states[1] {
		t.Fatal("старая очередь", states)
	}
}
func TestОтветDNS(t *testing.T) {
	req := dnsRequest{key: Key{local, remote, UDP}, iface: nic}
	b := batch{data: make([]byte, 128)}
	n := req.reply(&b, []byte{1, 2, 3})
	valid(t, b.data[:n])
	if k, ok := Parse(b.data[:n]); !ok || k.Local != remote || k.Remote != local || n != 31 {
		t.Fatal(k)
	}
}
