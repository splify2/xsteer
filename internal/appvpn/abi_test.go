package appvpn

import (
	"net/netip"
	"testing"
	"unsafe"
)

func TestРазметкаWinDivert(t *testing.T) {
	var a address
	if unsafe.Sizeof(a) != addressSize || unsafe.Offsetof(a.data) != 16 || unsafe.Offsetof(a.flags) != 10 {
		t.Fatal("размер или смещение")
	}
	a.stamp, a.layer, a.event = 100, 3, 4
	le.PutUint64(a.data[:], 1001)
	le.PutUint32(a.data[16:], 2020)
	for i, ap := range []netip.AddrPort{local, remote} {
		raw := ap.Addr().As16()
		for j, b := range raw {
			a.data[20+16*i+15-j] = b
		}
		le.PutUint16(a.data[52+2*i:], ap.Port())
	}
	a.data[56] = TCP
	if e, ok := a.flow(); !ok || e != (Event{Key{local, remote, TCP}, 2020, 1001, 100, false}) {
		t.Fatal(e)
	}
	a = incoming(nic, UDP)
	if a.iface() != nic || a.flags != 0xa0 {
		t.Fatal(a)
	}
}
func TestСтрокиIPHelper(t *testing.T) {
	for _, proto := range []byte{TCP, UDP} {
		for _, v6 := range []bool{false, true} {
			k := Key{local, remote, proto}
			if v6 {
				k = Key{netip.MustParseAddrPort("[2001:db8::1]:65500"), netip.MustParseAddrPort("[2001:db8::2]:443"), proto}
			}
			row := make([]byte, 0, 56)
			if proto == TCP && !v6 {
				row = le.AppendUint32(row, 5)
			}
			for _, ap := range []netip.AddrPort{k.Local, k.Remote} {
				row = append(row, ap.Addr().AsSlice()...)
				if v6 {
					row = le.AppendUint32(row, 0)
				}
				row = be.AppendUint16(row, ap.Port())
				row = append(row, 0, 0)
				if proto == UDP {
					break
				}
			}
			if proto == TCP && v6 {
				row = le.AppendUint32(row, 5)
			}
			row = le.AppendUint32(row, 101)
			buf := append([]byte{1, 0, 0, 0}, row...)
			if owner(buf, k) != 101 || owner(buf[:len(buf)-1], k) != 0 {
				t.Fatal(k)
			}
			row[len(row)-4] = 102
			buf[0] = 2
			if owner(append(buf, row...), k) != 0 {
				t.Fatal("два владельца")
			}
		}
	}
}
