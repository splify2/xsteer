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
// RTT объём с небольшим запасом. Управляем только верхней границей,
// исходные pacer, восстановление потерь и предел BBR/Brutal остаются.
type delaySender struct {
	cc.CongestionControlEx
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
	return (s.guard.limit == 0 || n < s.guard.limit) && s.CongestionControlEx.CanSend(n)
}
func (s *delaySender) GetCongestionWindow() cc.ByteCount {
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
	if !inFlight || s.guard.limit == 0 {
		return
	}
	// Запас для очереди уже учтён в limit. Удлинение интервала
	// сверх MinRTT второй раз ограничивало скорость на чистом пути.
	gap := time.Duration(int64(b) * int64(s.rtt.MinRTT()) / int64(s.guard.limit))
	s.paced = max(s.paced, at.Add(-2500*time.Microsecond)).Add(gap)
}
func (s *delaySender) HasPacingBudget(now monotime.Time) bool {
	return (s.guard.limit == 0 || s.paced <= now) && s.CongestionControlEx.HasPacingBudget(now)
}
func (s *delaySender) TimeUntilSend(prior cc.ByteCount) monotime.Time {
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
		s.guard.ack(at, s.rtt.MinRTT(), s.rtt.LatestRTT(), b, prior)
	}
}

type flightGuard struct {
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
			*g = flightGuard{start: now, last: now, pause: now, lowest: rtt}
			return
		}
		g.pause = now
	}
	g.last = now
	elapsed := now.Sub(g.start)
	if g.start.IsZero() || elapsed > max(4*base, 500*time.Millisecond) {
		*g = flightGuard{start: now, last: now, lowest: rtt}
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
		target := cc.ByteCount(int64(g.peak) * (base + 2*time.Millisecond).Microseconds() / g.lowest.Microseconds())
		switch {
		case extra > 3*time.Millisecond && (g.limit == 0 || g.peak >= g.limit*9/10):
			if g.limit == 0 {
				g.limit = g.peak
			}
			g.limit = max(floor, g.limit*7/8, min(g.limit, target))
		case g.limit != 0 && extra < 2500*time.Microsecond && g.peak >= g.limit*9/10:
			g.limit += max(6000, g.limit/24)
		}
	}
	g.start, g.lowest, g.delivered, g.peak = now, rtt, 0, 0
}

// В используемом quic-go статистику PacketsLost увеличивает встроенный
// Cubic. При внешнем CC берём события 1-RTT прямо из его обратной связи.
// Оценка служит только выбору FEC, на решение xlink не влияет.
type lossSample struct {
	at          monotime.Time
	acked, lost int
}

func (s *delaySender) OnCongestionEventEx(prior cc.ByteCount, at monotime.Time, acks []cc.AckedPacketInfo, lost []cc.LostPacketInfo) {
	s.CongestionControlEx.OnCongestionEventEx(prior, at, acks, lost)
	if s.enabled.Load() {
		s.sample.update(at, len(acks), len(lost), s.loss)
	}
}

func (l *lossSample) update(at monotime.Time, acks, lost int, rate *atomic.Uint32) {
	if l.at.IsZero() || at.Sub(l.at) > 3*time.Second {
		*l = lossSample{at: at}
		rate.Store(0)
	}
	l.acked += acks
	l.lost += lost
	total := l.acked + l.lost
	if total >= 32 && at.Sub(l.at) >= time.Second {
		loss := uint32(0)
		if l.lost > 0 {
			loss = uint32(max(1, 1000*l.lost/total))
		}
		rate.Store(loss)
		*l = lossSample{at: at}
	}
}
func (c *conn) DatagramLoss() uint32 { return c.loss.Load() }
