package appvpn

import (
	"bytes"
	"context"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
)

func TestPerProcessDNS(t *testing.T) {
	tab := NewTable(vpn)
	tab.BlockDoH = true
	for _, proto := range []byte{TCP, UDP} {
		for _, port := range []uint16{53, 443} {
			k := Key{local, netip.AddrPortFrom(netip.MustParseAddr("1.1.1.1"), port), proto}
			for _, act := range []Action{Direct, Tunnel} {
				tab.Observe(Event{Key: k, PID: uint32(act)}, act, time.Now())
				for _, mtu := range []int{0, 1400} {
					want := Direct
					if act == Tunnel {
						want = Drop
						if port == 53 && mtu > 0 {
							want = DNS
						}
					}
					if got := tab.Outbound(packet(k, 120), k, nic, 0, mtu, time.Now()); got != want {
						t.Fatalf("%v %v %v %v", k, act, mtu, got)
					}
				}
			}
		}
	}
}

// Реальные SYN, сегментированный запрос и два ответа в одном соединении.
// Между двумя стеками на месте драйвера работает dispatch.
func TestTCPDNSStream(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cli, link, err := dnsStack(local.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Destroy()
	d := newDevice(nil, vpn)
	d.state.Store(1400)
	d.fail = func(e error) { t.Error(e) }
	d.send = func(b *batch, n, count int) error {
		if count > 0 {
			if b.addrs[0].iface() != nic {
				t.Error("неверный интерфейс")
			}
			injectTCP(link, b.data[:n])
		}
		return nil
	}
	stop, err := d.startTCPDNS(ctx, func(ctx context.Context, q []byte) []byte { return bytes.Clone(q) })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			pkt := link.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			pkt.DecRef()
			b := batch{data: v.AsSlice(), length: uint32(v.Size())}
			b.addrs[0] = incoming(nic, TCP)
			err := d.dispatch(&b, 1, func(k Key, stamp int64) { d.table.Observe(Event{Key: k, PID: 42}, Tunnel, time.Now()) }, nil)
			v.Release()
			if err != nil {
				t.Error(err)
				return
			}
		}
	}()
	defer func() { cancel(); <-done }()
	conn, err := gonet.DialContextTCP(ctx, cli, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{8, 8, 8, 8}), Port: 53}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	for _, size := range []int{32, 3800} {
		msg := make([]byte, size+2)
		be.PutUint16(msg, uint16(size))
		msg[2] = 42
		for _, part := range [][]byte{msg[:1], msg[1:]} {
			if _, err = conn.Write(part); err != nil {
				t.Fatal(err)
			}
		}
		result := make([]byte, len(msg))
		if _, err = io.ReadFull(conn, result); err != nil || !bytes.Equal(result, msg) {
			t.Fatal(err)
		}
	}
}
