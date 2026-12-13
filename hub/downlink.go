package hub

import (
	"net"
	"sync"
	"time"

	"github.com/splify2/xsteer/transport"
	"github.com/splify2/xsteer/xlink"
)

type ratePolicy interface {
	DeviceKbps([32]byte) uint32
	ObserveDelivery([32]byte, xlink.Delivery)
}

// Одна группа для xtun, xdown и входов xlink. У гостя отдельный
// одноразовый ключ, на него распространяется только доля канала.
type downlinks struct {
	mu      sync.Mutex
	live    map[*downlink]struct{}
	count   map[[32]byte]uint32
	peak    uint32
	peakAt  time.Time
	running bool
}
type downlink struct {
	nc                            net.Conn
	key                           [32]byte
	negotiated                    bool
	link, device, total, parallel uint32
	sampled                       bool
	mu                            sync.Mutex
	closed                        bool
	prev                          xlink.Counters
	at                            time.Time
	guard                         lossGuard
	priorityUntil                 time.Time
	delivery                      xlink.Delivery
	applied                       uint32
}

func (d *downlink) snapshot() xlink.Delivery {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.delivery
}

// Окно состоит только из последовательных интервалов с потерями.
// Разовый всплеск, простой и переотправка единичного пакета его сбрасывают.
type lossGuard struct {
	bad     time.Duration
	bytes   uint64
	retry   time.Time
	ceiling uint32
	grow    time.Time
}

func (g *lossGuard) sample(now time.Time, dt time.Duration, sent, acked uint64, loss uint32, brutal bool) {
	if !brutal || sent < 10 || dt > 3*time.Second || loss <= 150 {
		g.bad, g.bytes = 0, 0
		if brutal && g.ceiling != 0 && loss < 50 && sent >= 10 && !now.Before(g.grow) {
			g.ceiling = min(10_000_000, g.ceiling+max(1, g.ceiling/10))
			g.grow = now.Add(10 * time.Second)
		}
		return
	}
	g.bad += dt
	g.bytes += acked
	if g.bad >= 10*time.Second {
		g.ceiling = uint32(max(uint64(9), min(uint64(10_000_000), g.bytes*8/uint64(g.bad.Milliseconds()))))
		g.retry = now.Add(30 * time.Second)
		g.grow = g.retry.Add(10 * time.Second)
		g.bad, g.bytes = 0, 0
	}
}
func share(want, link, device, total, parallel uint32) uint32 {
	if want == 0 || link == 0 || total == 0 || parallel == 0 {
		return 0
	}
	if device != 0 {
		want = min(want, device)
	}
	return min(want/parallel, link/total)
}
func (d *downlink) selectRate(now time.Time, target uint32) {
	if now.Before(d.priorityUntil) || now.Before(d.guard.retry) {
		target = 0
	}
	if d.guard.ceiling != 0 {
		target = min(target, d.guard.ceiling)
	}
	if target < 9 {
		target = 0
	}
	// Изменение измеренного пика на доли процента не должно
	// сбрасывать окно BBR или историю потерь Brutal.
	if d.applied != 0 && target > d.applied && target-d.applied < d.applied/20 {
		return
	}
	if d.delivery.Mode == "" || d.applied != target {
		d.delivery.Mode = transport.Downlink(d.nc, target)
		d.applied = target
		d.delivery.Target = 0
		if d.delivery.Mode == "brutal" {
			d.delivery.Target = target
		}
	}
}

// DATAGRAM и поток используют одно окно QUIC. Пока есть срочный трафик,
// сразу снимаем фиксированный темп, даже на единственном соединении.
func (d *downlink) priority() {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	now := time.Now()
	d.priorityUntil = now.Add(2 * time.Second)
	d.selectRate(now, 0)
}

func (d *downlink) request(want uint32) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.closed && d.delivery.Requested != want {
		d.delivery.Requested = want
		d.selectRate(time.Now(), share(want, d.link, d.device, d.total, d.parallel))
	}
}
func (d *downlink) adjust(now time.Time, link, device, total, parallel uint32) xlink.Delivery {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || parallel == 0 {
		return xlink.Delivery{}
	}
	dt := now.Sub(d.at)
	if d.at.IsZero() || dt >= 500*time.Millisecond {
		v := xlink.Stats(d.nc)
		if !d.at.IsZero() {
			d.sampled = true
			sent := v.Sent - min(v.Sent, d.prev.Sent)
			acked := v.Acked - min(v.Acked, d.prev.Acked)
			d.delivery.Delivered, d.delivery.Loss = deliveryDelta(v, d.prev, dt)
			d.guard.sample(now, dt, sent, acked, d.delivery.Loss, d.delivery.Mode == "brutal")
		}
		d.at, d.prev = now, v
	}
	d.link, d.device, d.total, d.parallel = link, device, total, parallel
	d.selectRate(now, share(d.delivery.Requested, link, device, total, parallel))
	return d.delivery
}
func (h *Hub) startDownlink(nc net.Conn, key [32]byte, want uint32, negotiated bool) *downlink {
	d := &downlink{nc: nc, key: key, negotiated: negotiated}
	d.delivery.Requested = want
	link := h.linkLimit()
	var device uint32
	if rp, ok := h.opt.Policy.(ratePolicy); ok {
		device = rp.DeviceKbps(key)
	}
	p := &h.downloads
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.live == nil {
		p.live = make(map[*downlink]struct{})
		p.count = make(map[[32]byte]uint32)
	}
	p.live[d] = struct{}{}
	p.count[key]++
	if !p.running {
		p.running = true
		time.AfterFunc(time.Second, h.sampleDownlinks)
	}
	now := time.Now()
	if link == 0 && p.peak >= 256 && now.Sub(p.peakAt) <= 5*time.Minute {
		link = p.peak
	}
	// Сужаем доли сразу при открытии параллельного соединения.
	// Расширение после закрытия подождёт ближайшего замера.
	total := uint32(len(p.live))
	for other := range p.live {
		if other == d {
			continue
		}
		other.mu.Lock()
		other.total, other.parallel = total, p.count[other.key]
		if other.key == key {
			other.device = device
		}
		other.link = link
		other.selectRate(now, share(other.delivery.Requested, link, other.device, total, other.parallel))
		other.mu.Unlock()
	}
	d.adjust(now, link, device, total, p.count[key])
	return d
}
func (h *Hub) stopDownlink(d *downlink) {
	p := &h.downloads
	p.mu.Lock()
	delete(p.live, d)
	p.count[d.key]--
	last := p.count[d.key] == 0
	if last {
		delete(p.count, d.key)
	}
	p.mu.Unlock()
	d.mu.Lock()
	d.closed = true
	short := last && !d.sampled
	v, prev, elapsed := d.delivery, d.prev, time.Since(d.at)
	d.mu.Unlock()
	// Короткий xdown мог завершиться до первого такта таймера.
	if rp, ok := h.opt.Policy.(ratePolicy); ok && short && elapsed >= time.Millisecond {
		cur := xlink.Stats(d.nc)
		if cur.Acked > prev.Acked {
			v.Delivered, v.Loss = deliveryDelta(cur, prev, elapsed)
			rp.ObserveDelivery(d.key, v)
		}
	}
}

func deliveryDelta(cur, prev xlink.Counters, dt time.Duration) (uint32, uint32) {
	sent := cur.Sent - min(cur.Sent, prev.Sent)
	lost := cur.Lost - min(cur.Lost, prev.Lost)
	acked := cur.Acked - min(cur.Acked, prev.Acked)
	rate := uint32(min(uint64(^uint32(0)), acked*8/uint64(dt.Milliseconds())))
	return rate, uint32(min(uint64(1000), lost*1000/max(uint64(1), sent)))
}

func (h *Hub) sampleDownlinks() {
	p := &h.downloads
	p.mu.Lock()
	jobs := make([]*downlink, 0, len(p.live))
	for d := range p.live {
		jobs = append(jobs, d)
	}
	peak := p.peak
	if len(jobs) == 0 {
		p.running = false
	}
	p.mu.Unlock()
	if len(jobs) == 0 {
		return
	}
	link := h.linkLimit()
	if link == 0 && peak >= 256 {
		link = peak
	}
	rp, _ := h.opt.Policy.(ratePolicy)
	samples := make(map[[32]byte]xlink.Delivery)
	var sum uint64
	now := time.Now()
	for _, j := range jobs {
		var device uint32
		if rp != nil {
			device = rp.DeviceKbps(j.key)
		}
		p.mu.Lock()
		v := j.adjust(now, link, device, uint32(len(p.live)), p.count[j.key])
		p.mu.Unlock()
		if v.Mode == "" {
			continue
		}
		sum += uint64(v.Delivered)
		s := samples[j.key]
		s.Delivered += v.Delivered
		s.Requested = max(s.Requested, v.Requested)
		s.Loss = max(s.Loss, v.Loss)
		s.Target += v.Target
		if s.Mode == "" || v.Mode == "brutal" {
			s.Mode = v.Mode
		}
		samples[j.key] = s
	}
	if rp != nil {
		for k, s := range samples {
			rp.ObserveDelivery(k, s)
		}
	}
	p.mu.Lock()
	if sum > uint64(p.peak) || now.Sub(p.peakAt) > 5*time.Minute {
		p.peak, p.peakAt = uint32(min(sum, uint64(^uint32(0)))), now
	}
	p.running = len(p.live) > 0
	if p.running {
		time.AfterFunc(time.Second, h.sampleDownlinks)
	}
	p.mu.Unlock()
}
