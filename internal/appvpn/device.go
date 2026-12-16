package appvpn

import (
	"errors"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/splify2/xsteer/tun"
	"github.com/splify2/xsteer/wire"
)

type frame struct {
	data  [wire.MTUDefault]byte
	n     int
	epoch uint64
}

type batch struct {
	addrs                   [batchSize]address
	data                    []byte
	length, addrBytes, sent uint32
}

// Device подаёт выбранные пакеты на границу Read устройства xtun.
// Запись в Wintun означала бы вход с сети в стек Windows. Для ответа
// восстанавливаем адрес и индекс той карты, на которой сокет их ждёт.
type Device struct {
	tcpDNS func([]byte)
	tun.Device
	table       *Table
	queue       chan frame
	first       frame
	timer       *time.Timer
	state       atomic.Uint64
	guard       func(bool) error
	fail        func(error)
	send        func(*batch, int, int) error
	replies     batch
	used, count int
}

func newDevice(dev tun.Device, addr netip.Addr) *Device {
	d := &Device{Device: dev, table: NewTable(addr), queue: make(chan frame, 2048)}
	d.replies.data = make([]byte, batchSize*wire.MTUDefault)
	return d
}

// Нулевой MTU закрывает очередь до установки блокировки WFP. При
// переподключении кадры, оставшиеся от старой сессии, теряют силу.
func (d *Device) StreamState(mtu int) {
	epoch := (d.state.Load()>>16 + 1) << 16
	d.state.Store(epoch)
	if err := d.guard(mtu != 0); err != nil {
		d.fail(err)
		return
	}
	if mtu > 0 {
		d.state.Store(epoch | uint64(min(mtu, wire.MTUDefault)))
	}
}
func (d *Device) enqueue(b []byte, state uint64) {
	mtu := int(uint16(state))
	if mtu < 576 {
		return
	}
	if len(b) > mtu {
		d.fragments(b, state, mtu)
		return
	}
	var f frame
	f.epoch = state
	f.n = copy(f.data[:], b)
	select {
	case d.queue <- f:
	default: // перегрузка не должна задерживать прямые пакеты
	}
}
func (d *Device) WaitRead(timeout time.Duration) (bool, error) {
	if d.first.n != 0 || len(d.queue) > 0 {
		return true, nil
	}
	if d.timer == nil {
		d.timer = time.NewTimer(timeout)
	} else {
		d.timer.Reset(timeout)
	}
	select {
	case d.first = <-d.queue:
		d.timer.Stop()
		return true, nil
	case <-d.timer.C:
		return false, nil
	}
}
func (d *Device) Read(p []byte) (int, error) {
	for {
		if d.first.n == 0 {
			select {
			case d.first = <-d.queue:
			default:
				return 0, tun.ErrAgain
			}
		}
		n := d.first.n
		d.first.n = 0
		if d.first.epoch == d.state.Load() && n <= len(p) {
			return copy(p, d.first.data[:n]), nil
		}
	}
}
func (d *Device) Write(p []byte) (int, error) {
	if len(p) > wire.MTUDefault {
		return 0, tun.ErrAgain
	}
	iface, ok := d.table.Inbound(p, time.Now())
	if !ok {
		return 0, tun.ErrAgain
	}
	d.replies.addrs[d.count] = incoming(iface, p[9])
	d.used += copy(d.replies.data[d.used:], p)
	d.count++
	if d.count == batchSize {
		return len(p), d.Flush()
	}
	return len(p), nil
}
func (d *Device) Flush() error {
	if d.count == 0 {
		return nil
	}
	err := d.send(&d.replies, d.used, d.count)
	d.used, d.count = 0, 0
	if err != nil {
		d.fail(err)
	}
	return err
}

type dnsRequest struct {
	stamp int64
	key   Key
	iface Interface
	query [4096]byte
	n     int
	state uint64
}

// Разбор одного RecvEx. Прямые пакеты уплотняются на месте вместе
// с исходными метаданными, и на всю пачку нужен только один SendEx.
func (d *Device) dispatch(b *batch, count int, resolve func(Key, int64), dns chan<- dnsRequest) error {
	now := time.Now()
	state := d.state.Load()
	data := b.data[:b.length]
	used, direct := 0, 0
	for i := 0; i < count; i++ {
		size := Size(data)
		if size == 0 {
			return errors.New("повреждённая пачка WinDivert")
		}
		p := data[:size]
		data = data[size:]
		k, ok := Parse(p)
		if !ok {
			continue
		}
		addr := b.addrs[i]
		if _, known := d.table.Lookup(k, addr.stamp); !known {
			resolve(k, addr.stamp)
		}
		action := d.table.Outbound(p, k, addr.iface(), addr.stamp, int(uint16(state)), now)
		switch action {
		case Direct:
			b.addrs[direct] = addr
			used += copy(b.data[used:], p)
			direct++
		case TooBig:
			// Ответ короче исходного пакета. Его можно добавить в ту же пачку.
			icmp := fragmentNeeded(p, uint16(state))
			b.addrs[direct] = incoming(addr.iface(), 1)
			used += copy(b.data[used:], icmp)
			direct++
		case Tunnel:
			d.enqueue(p, state)
		case DNS:
			if k.Proto == TCP {
				if d.tcpDNS != nil {
					d.tcpDNS(p)
				}
				continue
			}
			query := p[int(p[0]&15)*4+8:]
			if len(query) > 4096 {
				continue
			}
			req := dnsRequest{stamp: addr.stamp, key: k, iface: addr.iface(), state: state}
			req.n = copy(req.query[:], query)
			select {
			case dns <- req:
			default:
			}
		}
	}
	if len(data) != 0 {
		return errors.New("несовпадение числа пакетов и адресов WinDivert")
	}
	return d.send(b, used, direct)
}

func (r *dnsRequest) reply(b *batch, answer []byte) int {
	if len(answer) == 0 || len(answer) > 4096 {
		return 0
	}
	p := b.data[:28+len(answer)]
	clear(p[:28])
	p[0], p[8], p[9] = 0x45, 64, UDP
	be.PutUint16(p[2:], uint16(len(p)))
	be.PutUint16(p[24:], uint16(len(p)-20))
	copy(p[28:], answer)
	rewrite(p, r.key.Remote, false)
	rewrite(p, r.key.Local, true)
	b.addrs[0] = incoming(r.iface, UDP)
	return len(p)
}
