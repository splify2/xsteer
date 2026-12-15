//go:build xtunbench

package tun

import (
	"sync/atomic"
	"time"
)

// BenchGRO имитирует пересылку через Linux TUN. Через каждые N чтений
// склеиваем два готовых сегмента, первый целиком в линейной части skb.
// Склейку и обратное разбиение выполняет обычный код устройства.
type BenchGRO struct {
	Device
	pairs, drops atomic.Uint64
	every, count int
	in, out      *offload
	extra        [2048]byte
	pending      int
}

func NewBenchGRO(dev Device, every int) *BenchGRO {
	d := &BenchGRO{Device: dev, every: every}
	d.in = newOffload(d.readFrame, nil)
	d.out = newOffload(nil, func(frame []byte) (int, error) {
		vnetPut(frame[2:4], uint16(d.out.wrHdr+d.out.wrGSO))
		return copy(d.in.rd, frame), nil
	})
	return d
}

func (d *BenchGRO) Stats() (pairs, drops uint64) { return d.pairs.Load(), d.drops.Load() }

func (d *BenchGRO) WaitRead(t time.Duration) (bool, error) {
	if d.pending != 0 || d.in.segI < d.in.segN {
		return true, nil
	}
	return d.Device.WaitRead(t)
}

func (d *BenchGRO) Read(p []byte) (int, error) {
	n, err := d.in.read(p)
	if d.in.Dropped != 0 {
		d.drops.Store(d.in.Dropped)
	}
	return n, err
}

func (d *BenchGRO) readFrame(frame []byte) (int, error) {
	clear(frame[:vnetHdrLen])
	p := frame[vnetHdrLen:]
	n := d.pending
	if n != 0 {
		copy(p, d.extra[:n])
		d.pending = 0
	} else {
		var err error
		n, err = d.Device.Read(p)
		if err != nil {
			return 0, err
		}
	}
	d.count++
	if d.count < d.every || n < 1200 {
		return n + vnetHdrLen, nil
	}
	first := lookTCP(p[:n])
	if !first.ok || first.flags&^0x18 != 0 {
		return n + vnetHdrLen, nil
	}
	m, err := d.Device.Read(d.extra[:])
	if err == ErrAgain {
		return n + vnetHdrLen, nil
	}
	if err != nil {
		return 0, err
	}
	q := d.extra[:m]
	second := lookTCP(q)
	d.out.startRun(p[:n], first)
	if !second.ok || second.flags&^0x18 != 0 || second.plen != first.plen || !d.out.canAppend(q, second) {
		d.pending = m
		return n + vnetHdrLen, nil
	}
	d.out.appendRun(q, second)
	size := vnetHdrLen + d.out.wrLen
	if err := d.out.Flush(); err != nil {
		return 0, err
	}
	d.count = 0
	d.pairs.Add(1)
	return size, nil
}
