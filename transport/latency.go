package transport

import (
	"net"
	"sync/atomic"
	"time"

	cc "github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
)

// TuneTun применяется после согласования xtun. У других служб сохраняем
// штатные окна, в том числе у измерителей пропускной способности.
func TuneTun(nc net.Conn) func() {
	if c, ok := nc.(*conn); ok {
		c.tun.Store(true)
		return nil
	}
	return tuneTCP(nc)
}

// StartStriping вызывается писателем один раз при первой записи 07.
// На новых соединениях первая серия делит канал с уже разогнавшимся
// потоком. Если принять её задержку за устойчивую очередь, малое окно
// одного отправителя сдержит все последующие номера на приёмнике.
// Первые 400 мс работают штатные окно и pacer BBR или Brutal.
func StartStriping(nc net.Conn) {
	if c, ok := nc.(*conn); ok {
		c.warmUntil.Store(int64(monotime.Now().Add(400 * time.Millisecond)))
	}
}

// DATAGRAM обходит блокировку потока, но разделяет с ним окно. Пока
// очередь растёт, разрешаем держать в пути доставленный за минимальный
// RTT объём с небольшим запасом. При согласовании XLD1 и сильной
// перестановке включаем отдельное окно с собственным темпом.
type delaySender struct {
	cc.CongestionControlEx
	path      *conn
	adaptive  bool
	model     deliveryModel
	large     monotime.Time
	enabled   *atomic.Bool
	warmUntil *atomic.Int64
	loss      *atomic.Uint32
	sample    lossSample
	rtt       cc.RTTStatsProvider
	guard     flightGuard
	paced     monotime.Time
}

func (s *delaySender) SetRTTStatsProvider(p cc.RTTStatsProvider) {
	s.rtt = p
	s.CongestionControlEx.SetRTTStatsProvider(p)
}
func (s *delaySender) CanSend(n cc.ByteCount) bool {
	if s.model.window > 0 {
		return n < s.GetCongestionWindow()
	}
	return (s.guard.limit == 0 || n < s.guard.limit) && s.CongestionControlEx.CanSend(n)
}
func (s *delaySender) GetCongestionWindow() cc.ByteCount {
	if w := s.model.window; w > 0 {
		return w + w/3
	}
	w := s.CongestionControlEx.GetCongestionWindow()
	if s.guard.limit != 0 {
		w = min(w, s.guard.limit)
	}
	return w
}

// Даже при ограниченном окне серия ACK может сразу разрешить передачу
// десятков килобайт. Кредит не накапливается дольше 2,5 мс. Таймер
// обслуживает сам QUIC, писатель и отправитель DATAGRAM не спят под замком.
func (s *delaySender) OnPacketSent(at monotime.Time, prior cc.ByteCount, n cc.PacketNumber, b cc.ByteCount, inFlight bool) {
	s.CongestionControlEx.OnPacketSent(at, prior, n, b, inFlight)
	if !inFlight {
		return
	}
	if b > 1100 {
		s.large = at
	}
	if w := s.model.window; w > 0 {
		s.model.sent += b
		gap := time.Duration(int64(b) * int64(s.model.base) / int64(w))
		s.paced = max(s.paced, at.Add(-1500*time.Microsecond)).Add(gap)
		return
	}
	if s.guard.limit == 0 {
		return
	}
	// Запас для очереди уже учтён в limit. Удлинение интервала
	// сверх MinRTT второй раз ограничивало скорость на чистом пути.
	base := s.rtt.MinRTT()
	credit := 2500 * time.Microsecond
	if s.guard.tight {
		base = s.model.baseRTT(base)
		credit = time.Millisecond
	}
	gap := time.Duration(int64(b) * int64(base) / int64(s.guard.limit))
	s.paced = max(s.paced, at.Add(-credit)).Add(gap)
}
func (s *delaySender) HasPacingBudget(now monotime.Time) bool {
	if s.model.window > 0 {
		return s.paced <= now
	}
	return (s.guard.limit == 0 || s.paced <= now) && s.CongestionControlEx.HasPacingBudget(now)
}
func (s *delaySender) TimeUntilSend(prior cc.ByteCount) monotime.Time {
	if s.model.window > 0 {
		return s.paced
	}
	deadline := s.CongestionControlEx.TimeUntilSend(prior)
	if s.guard.limit != 0 {
		deadline = max(deadline, s.paced)
	}
	return deadline
}

func (s *delaySender) OnPacketAcked(n cc.PacketNumber, b, prior cc.ByteCount, at monotime.Time) {
	s.CongestionControlEx.OnPacketAcked(n, b, prior, at)
	if s.enabled.Load() {
		if at < monotime.Time(s.warmUntil.Load()) {
			s.guard = flightGuard{}
			return
		}
		base, rtt := s.rtt.MinRTT(), s.rtt.LatestRTT()
		protected := false
		if s.path != nil {
			if s.path.wide.Load() {
				s.model.observeRTT(at, rtt)
				protected = at < monotime.Time(s.path.bulkUntil.Load())
				if protected && s.adaptive {
					high := s.loss.Load() >= 40 || s.sample.highLoss()
					s.model.adjust(at, rtt, prior, high, s.path.pathLoss.Load())
				} else {
					s.model.window = 0
				}
				if protected {
					base = s.model.baseRTT(base)
				}
			}
			s.model.ack(at, b, base, &s.path.bdp)
		}
		if protected != s.guard.tight {
			// Старый предел рассчитан для другого темпа и базы RTT.
			s.guard = flightGuard{tight: protected}
		}
		if protected {
			// Если обратно идут почти одни ACK, их RTT измеряет
			// в основном очередь прямого пути. Не зажимаем ACK.
			if s.path.ackRun.Load() >= 16 || s.large.IsZero() || at.Sub(s.large) > max(4*base, 250*time.Millisecond) {
				s.guard = flightGuard{tight: true}
				if s.adaptive && s.model.base >= 5*time.Millisecond && s.model.base <= time.Second && s.loss.Load() >= 3 && s.path.ackRun.Load() >= 16 {
					// Кумулятивные ACK уже ограничены скоростью
					// получения данных. На обратном пути держим
					// запас для серии подтверждений после FEC.
					s.model.window = max(s.model.window, 144000)
					s.model.round = at
				}
				return
			}
			if smooth := s.rtt.SmoothedRTT(); smooth > rtt && smooth < 2*base {
				rtt = (smooth + rtt) / 2
			}
		}
		if !protected || rtt >= base {
			s.guard.ack(at, base, rtt, b, prior)
		}
	}
}

type flightGuard struct {
	tight                  bool
	start, last, pause     monotime.Time
	lowest                 time.Duration
	delivered, peak, limit cc.ByteCount
}

func (g *flightGuard) ack(now monotime.Time, base, rtt time.Duration, b, prior cc.ByteCount) {
	if base < 5*time.Millisecond || base > time.Second || rtt < base {
		g.limit = 0
		return
	}
	// Две длинные паузы за два RTT означают, что ACK идут группами.
	// Тогда даже минимум за пол-RTT может измерять ожидание следующей
	// группы на обратном пути. Оставляем штатное окно BBR или Brutal
	// до появления непрерывной серии. Одной паузы для сброса мало.
	if !g.last.IsZero() && now.Sub(g.last) >= max(10*time.Millisecond, base/2) {
		if !g.pause.IsZero() && now.Sub(g.pause) <= 2*base {
			*g = flightGuard{tight: g.tight, start: now, last: now, pause: now, lowest: rtt}
			return
		}
		g.pause = now
	}
	g.last = now
	elapsed := now.Sub(g.start)
	if g.start.IsZero() || elapsed > max(4*base, 500*time.Millisecond) {
		*g = flightGuard{tight: g.tight, start: now, last: now, lowest: rtt}
		return
	}
	// В установившемся режиме отсчёт на границе принадлежит
	// закончившемуся интервалу. Не разгоняемся дважды по одному ACK.
	if g.limit != 0 && g.delivered == 0 {
		g.lowest = rtt
	} else {
		g.lowest = min(g.lowest, rtt)
	}
	g.delivered += b
	g.peak = max(g.peak, prior)
	// Первую растущую очередь обнаруживаем за половину RTT.
	// После изменения окна ждём полный оборот, иначе запаздывающие
	// ACK второй раз урежут окно за ту же очередь.
	interval := base
	if g.limit == 0 {
		interval /= 2
	}
	if elapsed < max(10*time.Millisecond, interval) {
		return
	}
	const floor = 16 * 1500
	extra := g.lowest - base
	if g.peak >= floor && g.delivered >= floor/4 {
		// Коррекция по отношению RTT устойчива к сгруппированным
		// подтверждениям. Не уменьшаем окно по одиночному провалу скорости.
		targetDelay, high, low, step := 2*time.Millisecond, 3*time.Millisecond, 2500*time.Microsecond, max(6000, g.limit/24)
		if g.tight {
			targetDelay, high, low, step = 500*time.Microsecond, 1500*time.Microsecond, time.Millisecond, max(4000, g.limit/48)
		}
		target := cc.ByteCount(int64(g.peak) * (base + targetDelay).Microseconds() / g.lowest.Microseconds())
		switch {
		case extra > high && (g.limit == 0 || g.peak >= g.limit*9/10):
			if g.limit == 0 {
				g.limit = g.peak
			}
			// На разгоне с FEC первая очередь может занимать половину
			// RTT. При ограничении шага 1/8 она сохранялась ещё
			// несколько оборотов. Цель по-прежнему задаёт минимум RTT.
			lower := g.limit * 7 / 8
			if g.tight {
				lower = g.limit * 3 / 4
			}
			g.limit = max(floor, lower, min(g.limit, target))
		case g.limit != 0 && extra < low && g.peak >= g.limit*9/10:
			g.limit += step
		}
	}
	g.start, g.lowest, g.delivered, g.peak = now, rtt, 0, 0
}

// В используемом quic-go статистику PacketsLost увеличивает встроенный
// Cubic. При внешнем CC берём события 1-RTT прямо из его обратной связи.
// Нужны и доля пропущенных номеров, и частота независимых событий.
// У xlink отдельные счётчики за весь срок соединения.
type lossSample struct {
	at, lastEvent monotime.Time
	events        int
	acked, lost   int
}

func (s *delaySender) OnCongestionEventEx(prior cc.ByteCount, at monotime.Time, acks []cc.AckedPacketInfo, lost []cc.LostPacketInfo) {
	if s.enabled.Load() {
		protect := s.sample.update(at, len(acks), len(lost), s.loss)
		if len(lost) > 0 && s.path != nil && s.path.wide.Load() {
			// Опережающий ACK может объявить потерянными сразу
			// несколько десятков номеров. Не ждём секундного отчёта.
			if protect || s.sample.highLoss() && s.model.reordered(at) {
				s.path.bulkUntil.Store(int64(at.Add(3 * time.Second)))
			}
		}
		if len(lost) > 0 && s.adaptive && s.path != nil && at < monotime.Time(s.path.bulkUntil.Load()) && s.model.tolerate(s.sample, s.loss.Load(), len(lost)) {
			// Отменяем только реакцию BBR на одиночные потери. Удаляем
			// состояние из sampler, не выдавая пропуски за доставку.
			// quic-go уже назначил повторы потока и обновил статистику.
			for _, p := range lost {
				s.CongestionControlEx.OnPacketNeutered(p.PacketNumber)
				prior -= min(prior, p.BytesLost)
			}
			lost = nil
		}
	}
	s.CongestionControlEx.OnCongestionEventEx(prior, at, acks, lost)
}

func (l *lossSample) highLoss() bool {
	total := l.acked + l.lost
	return l.events >= 2 && total >= 64 && 1000*l.lost >= 40*total
}

func (l *lossSample) update(at monotime.Time, acks, lost int, rate *atomic.Uint32) bool {
	if l.at.IsZero() || at.Sub(l.at) > 3*time.Second {
		*l = lossSample{at: at}
		rate.Store(0)
	}
	l.acked += acks
	l.lost += lost
	total := l.acked + l.lost
	// Переполнение одного UDP-буфера может стоить десятков соседних
	// номеров даже на чистой линии. Считаем такие серии одним событием.
	// До завершения секундной выборки уже можно защитить разгон TCP.
	if lost > 0 && (l.lastEvent.IsZero() || at.Sub(l.lastEvent) >= time.Millisecond) {
		l.events++
		l.lastEvent = at
	}
	protect := lost > 0 && total >= 32 && l.events >= 3 && 1000*l.events >= 3*total
	if total >= 32 && at.Sub(l.at) >= time.Second {
		loss := uint32(0)
		if l.lost > 0 {
			loss = uint32(max(1, 1000*l.lost/total))
		}
		rate.Store(loss)
		*l = lossSample{at: at}
	}
	return protect
}
func (c *conn) DatagramLoss() uint32 { return c.loss.Load() }
