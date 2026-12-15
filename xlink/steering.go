package xlink

import (
	"time"

	"github.com/splify2/xsteer/wire"
)

// Причина даёт право проверить замену. Класс канала и оценки из
// каталога в этот перечень не входят.
type Reason string

const (
	Loss    Reason = "loss"
	Delay   Reason = "delay"
	Down    Reason = "unavailable"
	Removed Reason = "removed"
	Manual  Reason = "manual"
	MinStay        = 60 * time.Second
	Confirm        = 30 * time.Second
	MaxGap         = 6 * time.Second
)

func (r Reason) Text() string {
	switch r {
	case Loss:
		return "устойчивые потери"
	case Delay:
		return "устойчивый рост RTT"
	case Down:
		return "нет связи или не прошло рукопожатие"
	case Removed:
		return "узел или транспорт отключён либо отозван"
	case Manual:
		return "ручной выбор"
	}
	return ""
}

type streak struct {
	since time.Time
	count int
}

func (s *streak) observe(now time.Time, bad bool) bool {
	if !bad {
		*s = streak{}
		return false
	}
	if s.count == 0 {
		s.since = now
	}
	s.count++
	return s.confirmed(now)
}
func (s streak) confirmed(now time.Time) bool {
	return s.count >= 12 && now.Sub(s.since) >= Confirm
}

// Третий минимум за последние пять минут. Единичный ошибочно
// короткий RTT не должен навсегда стать эталоном.
type baseline struct {
	samples [150]uint32
	pos     int
	start   time.Time
}

func (b *baseline) observe(now time.Time, v uint32) uint32 {
	if b.start.IsZero() {
		b.start = now
	}
	for now.Sub(b.start) >= 2*time.Second {
		b.start = b.start.Add(2 * time.Second)
		b.pos = (b.pos + 1) % len(b.samples)
		b.samples[b.pos] = 0
	}
	if v != 0 {
		b.samples[b.pos] = v
	}
	var a, c, d uint32
	for _, x := range b.samples {
		if x == 0 {
			continue
		}
		if a == 0 || x < a {
			x, a = a, x
		}
		if x != 0 && (c == 0 || x < c) {
			x, c = c, x
		}
		if x != 0 && (d == 0 || x < d) {
			d = x
		}
	}
	return d
}

func saturated(c Capacity, rate uint32) bool {
	return c.CPU > 0 && uint64(rate)*10 >= uint64(c.CPU)*9 ||
		c.Limit > 0 && (uint64(rate)+uint64(c.Busy))*10 >= uint64(c.Limit)*9
}
func occupied(c Capacity) bool {
	return c.Busy >= 256 && (c.Limit == 0 || uint64(c.Busy)*4 >= uint64(c.Limit))
}

func (d *Detector) observe(now time.Time, s Sample, a, b Capacity) {
	if !d.last.IsZero() && (now.Before(d.last) || now.Sub(d.last) > MaxGap) {
		*d = Detector{}
	}
	d.last = now
	busy := occupied(a) || occupied(b)
	full := saturated(a, s.Rate) || saturated(b, s.Rate)
	v := s.RTT
	if busy || full {
		v = 0
	}
	d.base = d.history.observe(now, v)
	high := v >= 180000 || d.base > 0 && uint64(v) >= uint64(d.base)+uint64(max(40000, d.base/2))
	// Не выдаём единичные повторы служебных пакетов за потерю потока.
	losses := s.Loss >= 20 && s.Rate >= 32 && !busy && !full
	d.reason = ""
	if d.delay.observe(now, high) {
		d.reason = Delay
	}
	if d.loss.observe(now, losses) {
		d.reason = Loss
	}
}

// Только непрерывная серия в текущей сессии, без гистерезиса
// отображения. После нормального замера отменяем и начатую пробу.
func (d *Detector) Degradation() Reason { return d.reason }

// Стоимость в микросекундах. Полоса влияет только на неудовлетворённый
// спрос, максимум на 25 мс. Все произведения вычисляются в 64 битах.
func Cost(s Sample, demand uint32) uint64 {
	cost := uint64(s.RTT) + 3000*uint64(min(s.Loss, 100))
	if demand > s.Rate && s.Rate > 0 {
		cost += 25000 * uint64(demand-s.Rate) / uint64(demand)
	}
	return cost
}

func Improves(base, candidate Sample, demand uint32) bool {
	if base.RTT == 0 || candidate.RTT == 0 || candidate.Loss >= 10 || candidate.Rate == 0 {
		return false
	}
	cur, next := Cost(base, demand), Cost(candidate, demand)
	return next+15000 <= cur && next*5 <= cur*4
}

// Для смены из-за качества нужны две удачные независимые пробы.
// Сравниваем худшие показатели, а не случайный минимум.
func Select(paths []Path, base Sample, demand uint32, probe func(Path) (Sample, error)) (Path, Sample, bool) {
	var best Path
	var q Sample
	for _, p := range paths[:min(len(paths), 3)] {
		a, e := probe(p)
		if e != nil || !Improves(base, a, demand) {
			continue
		}
		b, e := probe(p)
		if e != nil || !Improves(base, b, demand) {
			continue
		}
		v := Sample{Rate: min(a.Rate, b.Rate), RTT: max(a.RTT, b.RTT), Loss: max(a.Loss, b.Loss)}
		if Improves(base, v, demand) && (q.RTT == 0 || Cost(v, demand) < Cost(q, demand)) {
			best, q = p, v
		}
	}
	return best, q, q.RTT != 0
}

// Разрешение только на проверку качества. Отзыв и недоступность
// обрабатываются отдельно. Закрепление исключает смену входного узла.
func Eligible(reason Reason, stay time.Duration) bool {
	return (reason == Loss || reason == Delay) && stay >= MinStay
}

// RetryDelay ограничивает только повтор поиска. Само истечение этого
// времени не даёт оснований проверять другой вход.
func RetryDelay(configured time.Duration) time.Duration {
	if configured <= 0 {
		configured = wire.ProbeEveryMS * time.Millisecond
	}
	return max(30*time.Second, configured)
}
