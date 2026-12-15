package qos

import (
	"sync/atomic"
	"time"
)

// Один снимок читают состояние клиента, отчёты и панель. Чтение не
// сбрасывает максимум для остальных потребителей. На проводе только QueueUS.
type Stage uint8

const (
	Wait     Stage = iota // до выбора писателем
	Write                 // вызов писателя с шифрованием и ожиданием транспорта
	Stream                // от входа в очередь до возврата писателя
	Datagram              // до возврата SendDatagram
	Device                // Write или Flush устройства
	stages
)

type Counters struct {
	Before, Recovered atomic.Uint64
	peaks             [stages][3]atomic.Uint64
}

func (c *Counters) Measure(stage Stage, start, end time.Time) {
	if c == nil {
		return
	}
	sec := uint32(end.Unix())
	us := max(1, min(end.Sub(start).Microseconds(), 1<<32-1))
	// Секунда и максимум обновляются одним CAS. Вытесненный писатель
	// не может перезаписать более свежий интервал.
	cell := &c.peaks[stage][sec%3]
	v := uint64(sec)<<32 | uint64(us)
	for old := cell.Load(); old < v; old = cell.Load() {
		if cell.CompareAndSwap(old, v) {
			break
		}
	}
}

func (c *Counters) Peak(stage Stage, now time.Time) uint64 {
	var us uint32
	for i := range c.peaks[stage] {
		v := c.peaks[stage][i].Load()
		if uint32(now.Unix())-uint32(v>>32) < 3 {
			us = max(us, uint32(v))
		}
	}
	return uint64(us)
}

// Delays детализирует QueueUS в локальном состоянии, без расширения отчёта.
type Delays struct{ Wait, Write, Stream, Datagram, Device uint64 }

func (c *Counters) Delays(now time.Time) Delays {
	return Delays{c.Peak(Wait, now), c.Peak(Write, now), c.Peak(Stream, now), c.Peak(Datagram, now), c.Peak(Device, now)}
}
