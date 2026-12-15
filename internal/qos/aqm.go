package qos

import (
	"encoding/binary"
	"math"
	"time"

	"github.com/splify2/xsteer/csum"
)

// Дисциплина по времени пребывания. Короткие серии после группировки
// ACK должны успевать рассосаться без сигнала перегрузки. Состояние
// принадлежит единственному писателю соответствующего класса.
type sojourn struct {
	lastFlow                   uint32
	lastTCP, competing, signal time.Time
	next                       time.Time
	count                      int
}

func (s *sojourn) reject(p *Packet, now time.Time, remaining int) bool {
	const interval = 100 * time.Millisecond
	// Несколько больших окон TCP могут заполнить и очередь класса,
	// и TUN перед классификатором. Тогда даже Fast ждёт чтения из TUN.
	// Редкий сигнал одному из конкурирующих потоков без ECN. У одиночного
	// потока, 07 и старого транспорта сохраняем обратное давление.
	if p.budget != nil && p.budget.wide && p.flow != 0 && p.TCP() && p.Data()[1]&3 == 0 {
		if s.lastFlow != p.flow && s.lastFlow != 0 && now.Sub(s.lastTCP) < interval {
			s.competing = now
		}
		s.lastFlow, s.lastTCP = p.flow, now
		if remaining >= 64 && now.Sub(s.competing) < interval && now.Sub(p.at) > 25*time.Millisecond && now.Sub(s.signal) >= interval {
			s.signal = now
			return true
		}
	}
	if remaining < 4 || now.Sub(p.at) < 8*time.Millisecond {
		s.next, s.count = time.Time{}, 0
		return false
	}
	if s.next.IsZero() {
		s.next = now.Add(interval)
		return false
	}
	if now.Before(s.next) {
		return false
	}
	s.count = min(100, s.count+1)
	s.next = now.Add(time.Duration(float64(interval) / math.Sqrt(float64(s.count))))
	b := p.Data()
	ordered := len(b) >= 9 && b[0] == Ordered
	if ordered {
		b = b[9:]
	}
	if len(b) >= 20 && b[0]>>4 == 4 && b[1]&3 != 0 {
		// Источник согласовал ECN. Сохраняем DSCP и помечаем CE.
		n := int(b[0]&15) * 4
		if n >= 20 && n <= len(b) {
			b[1] |= 3
			b[10], b[11] = 0, 0
			binary.BigEndian.PutUint16(b[10:], csum.Of(b[:n]))
			return false
		}
	}
	// Пропуск уже выданного номера 07 задержал бы весь поток
	// на срок восстановления порядка. Ограничиваем его окном носителя.
	// Одиночный TCP без ECN уже получает обратное давление при
	// заполнении очереди. Даже одиночный разрыв на большом BDP может
	// привести к повторной передаче всего окна.
	return !ordered && len(b) >= 20 && b[0]>>4 == 4 && b[9] == 17
}
