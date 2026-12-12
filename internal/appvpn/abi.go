package appvpn

import (
	"encoding/binary"
	"net/netip"
)

// WINDIVERT_ADDRESS из windivert.h версии 2.2. Байтовые поля исключают
// зависимость от раскладки битовых полей компилятора C.
type address struct {
	stamp                         int64
	layer, event, flags, reserved byte
	padding                       uint32
	data                          [64]byte
}

const (
	addressSize = 80
	batchSize   = 64
	ipChecksum  = 1 << 5
	tcpChecksum = 1 << 6
	udpChecksum = 1 << 7
)

var le = binary.LittleEndian

func (a *address) iface() Interface { return Interface{le.Uint32(a.data[:]), le.Uint32(a.data[4:])} }
func incoming(i Interface, proto byte) address {
	a := address{flags: ipChecksum}
	if proto == TCP {
		a.flags |= tcpChecksum
	}
	if proto == UDP {
		a.flags |= udpChecksum
	}
	le.PutUint32(a.data[:], i.Index)
	le.PutUint32(a.data[4:], i.Sub)
	return a
}

func (a *address) flow() (Event, bool) {
	d := a.data[:]
	proto := d[56]
	if proto != TCP && proto != UDP {
		return Event{}, false
	}
	switch a.event {
	case 1, 2, 3, 4, 6, 7: // создание и удаление потока, bind, connect, accept, close
	default:
		return Event{}, false
	}
	endpoint := func(offset, port int) netip.AddrPort {
		var raw [16]byte
		for i := range raw {
			raw[i] = d[offset+15-i]
		}
		return netip.AddrPortFrom(netip.AddrFrom16(raw).Unmap(), le.Uint16(d[port:]))
	}
	k := Key{endpoint(20, 52), endpoint(36, 54), proto}
	return Event{k, le.Uint32(d[16:]), le.Uint64(d), a.stamp, a.event == 2 || a.event == 7}, true
}

// IP Helper возвращает адреса и порты в сетевом порядке, PID и число
// строк в порядке хоста. UDP не содержит удалённого адреса. При общем
// порте с разными владельцами не выбираем первый попавшийся процесс.
func owner(rows []byte, k Key) uint32 {
	if len(rows) < 4 {
		return 0
	}
	count := le.Uint32(rows)
	rows = rows[4:]
	v6 := k.Local.Addr().Is6()
	tcp := k.Proto == TCP
	width, port := 4, 4
	if v6 {
		width, port = 16, 20
	}
	stride, offset := port+8, 0
	if tcp {
		stride = 2*(port+4) + 8
		if !v6 {
			offset = 4
		}
	}
	var pid uint32
	for ; count > 0 && len(rows) >= stride; count-- {
		row := rows[:stride]
		rows = rows[stride:]
		match := func(pos int, ap netip.AddrPort, wild bool) bool {
			addr, _ := netip.AddrFromSlice(row[pos : pos+width])
			return be.Uint16(row[pos+port:]) == ap.Port() && (addr == ap.Addr() || wild && addr.IsUnspecified())
		}
		if !match(offset, k.Local, !tcp) || tcp && !match(offset+port+4, k.Remote, false) {
			continue
		}
		candidate := le.Uint32(row[stride-4:])
		if candidate == 0 || pid != 0 && candidate != pid {
			return 0
		}
		pid = candidate
	}
	return pid
}
