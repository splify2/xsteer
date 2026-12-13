package service

import (
	"sync/atomic"
	"time"
)

// Считаем только новые куски с проверенным хешем, полученные разными
// работниками. Время подготовки манифеста и проверки .part не входит.
type receiveProbe struct {
	started  time.Time
	bytes    int64
	worker   int
	multiple bool
	rate     atomic.Uint32
}

func (p *receiveProbe) observe(now time.Time, worker, n int) uint32 {
	if p.rate.Load() > 0 {
		return 0
	}
	if p.bytes == 0 {
		p.worker = worker
	} else if p.worker != worker {
		p.multiple = true
	}
	p.bytes += int64(n)
	dt := now.Sub(p.started)
	if !p.multiple || dt < time.Second || p.bytes < 512<<10 {
		return 0
	}
	kbps := uint32(min(int64(10_000_000), p.bytes*8/dt.Milliseconds()))
	p.rate.Store(kbps)
	return kbps
}
