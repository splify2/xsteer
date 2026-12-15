package noise

import (
	"context"
	"encoding/binary"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/splify2/xsteer/internal/qos"
	"github.com/splify2/xsteer/wire"
)

const (
	// В запросе IK бит 0x40 свободен. В ответе он по-прежнему
	// обозначает Path. Ответ XLD1 занимает резерв только msg2.
	flagXLoss   = 0x40
	xlossReply  = "XLD1"
	XLossMTU    = 1200
	dgProbe     = 9
	dgEcho      = 10
	probeSize   = XLossMTU + 9
	probePeriod = 500 * time.Millisecond
)

func (hs *HS) offerXLoss() bool {
	return hs.XLoss && hs.datagramFlag() != 0 && hs.ClassFlag&FlagClasses != 0
}

type datagramPath struct {
	// Адрес на момент IK нужен только для выбора способа распределения
	// пакетов. Не использовать его для проверки подлинности или доступа.
	peerIP       netip.Addr
	initialUntil time.Time
	probe, echo  atomic.Uint64
	blocked      atomic.Bool
	measured     atomic.Uint32 // 0 неизвестно, иначе потеря в тысячных + 1
	buf          [XLossMTU + 18 + 32]byte
	bulk         qos.BulkEncoder
	decoder      *qos.BulkDecoder
	// Приёмник считает уникальные аутентифицированные номера. Поздние
	// пакеты компенсируют пробелы до подведения итогов интервала.
	since           time.Time
	last, delivered uint64
	estimate        uint16
}

func (p *TunPackets) Available() bool { return p != nil && !p.path.blocked.Load() }
func (p *TunPackets) Wide() bool      { return p != nil && p.keys != nil && p.keys.wide }
func (p *TunPackets) MTU() int {
	if p.Wide() {
		return XLossMTU
	}
	return DatagramMax
}
func (p *TunPackets) Queue() *qos.Queue {
	if p == nil {
		return qos.NewQueue()
	}
	if c, ok := p.nc.(interface{ DatagramBDP() int64 }); ok {
		if p.Wide() {
			return qos.NewAdaptiveQueue(c.DatagramBDP, func() bool {
				return !p.Available() || p.localLoss() < 3
			})
		}
		return qos.NewDatagramQueue(c.DatagramBDP, p.Wide())
	}
	return qos.NewDatagramQueue(func() int64 { return 0 }, p.Wide())
}

func (p *TunPackets) seal(dst, b []byte) ([]byte, error) {
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	if p.closed {
		return nil, ErrChannel
	}
	return p.keys.sealTo(dst, b)
}

// SharedPath применим только к соединениям одного пира. Равный IP
// служит подсказкой об общем канале, порты QUIC могут различаться.
func (p *TunPackets) SharedPath(other *TunPackets) bool {
	return p.Wide() && other.Wide() && p.path.peerIP.IsValid() && p.path.peerIP == other.path.peerIP
}

// SeedBulk вызывается писателем перед первыми данными. Пока собственное
// измерение не готово, потеря в начале slow start переводит внутренний TCP
// в медленный линейный рост. У соседнего QUIC уже могут быть пробы Fast.
// Заимствуем только признак потерь, не окно и не счётчики другого пути.
func (p *TunPackets) SeedBulk(other *TunPackets) {
	if other == p || !p.SharedPath(other) || !other.Available() {
		return
	}
	// До старта загрузки у Fast может не набраться трёх раздельных
	// событий за секунду. Для старта на соседнем соединении принимаем
	// также совпадение пропусков в эхо и потерь по xlink.
	if other.localLoss() >= 3 || other.path.measured.Load() >= 4 && other.Loss.Load() >= 3 {
		p.path.initialUntil = time.Now().Add(3 * time.Second)
	}
}

// В QUIC решение о переходе принимает отправитель по исходам именно
// этого направления. В xlink попадают также потери обратного канала,
// а эхо редких проб может долго хранить прежнюю оценку.
func (p *TunPackets) localLoss() uint32 {
	if c, ok := p.nc.(interface{ BulkLoss() uint32 }); ok {
		return c.BulkLoss()
	}
	// У носителя без счётчика событий остаются отчёты получателя.
	return max(1, p.path.measured.Load()) - 1
}

func (p *TunPackets) bulkLoss() uint32 {
	loss := p.localLoss()
	measured := p.path.measured.Load()
	if measured != 0 {
		p.path.initialUntil = time.Time{}
	} else if !p.path.initialUntil.IsZero() && time.Now().Before(p.path.initialUntil) {
		loss = max(loss, 3)
	}
	// При перестановке QUIC объявляет потерянными и поздние пакеты.
	// Для размера группы точнее пропуски на стороне получателя.
	if loss >= 3 && measured >= 4 {
		return measured - 1
	}
	return loss
}

// Единственный писатель Normal/Bulk не удерживает sendMu при ожидании
// окна QUIC. При отказе SendDatagram исходный пакет ещё у писателя,
// поэтому его можно один раз передать потоком.
// Запись 05 содержит не более восьми чистых ACK размером до 120 байт.
// Тот же буфер остаётся пригодным для записи потоком при отказе QUIC.
func (p *TunPackets) Record(q *qos.Queue, pkt *qos.Packet, scratch []byte, batch bool) (row []byte, n, count, size int) {
	if pkt.ACK && p.Wide() {
		row, n, count, size = q.StreamRecord(pkt, scratch, batch)
		p.sendData(pkt, row[wire.HdrRoom:wire.HdrRoom+n])
		return
	}
	if p.sendData(pkt, pkt.Data()) {
		return nil, 0, 1, len(pkt.Data())
	}
	return q.StreamRecord(pkt, scratch, batch && (p == nil || pkt.Class == qos.Bulk || pkt.TCP() || p.path.blocked.Load()))
}

func (p *TunPackets) sendData(pkt *qos.Packet, b []byte) bool {
	if !p.Available() {
		return false
	}
	ackBatch := p.Wide() && pkt.ACK && b[0] == wire.CtlBatch
	ordered := len(b) >= 29 && b[0] == qos.Ordered && b[9]>>4 == 4
	if !p.Wide() && (pkt.Class != qos.Normal || pkt.TCP()) ||
		ordered && (!p.Wide() || len(b) > XLossMTU+9) ||
		!ordered && !ackBatch && (len(b) > p.MTU() || wire.FrameKind(b) != wire.KindIPv4) {
		return false
	}
	if path, ok := p.nc.(interface{ DatagramACK(bool) }); ok && p.Wide() {
		path.DatagramACK(pkt.ACK)
	}
	bulk := p.Wide() && (pkt.Class == qos.Bulk || pkt.Class == qos.Normal && pkt.TCP())
	var loss uint32
	if bulk {
		loss = p.bulkLoss()
		// В чистом режиме обычный поток объединяет до восьми IP за
		// одну запись. Не расходуем номер DATAGRAM, не блокируем Fast.
		// При возврате на поток сначала заканчиваем начатую группу.
		if loss < 3 && p.path.bulk.Idle() {
			return false
		}
	}
	conn := p.nc.(DatagramConn)
	send := func(data []byte) bool {
		sealed, err := p.seal(p.path.buf[:], data)
		if err != nil || conn.SendDatagram(sealed) != nil {
			if data[0] == qos.BulkRepair && data[5] >= data[6] {
				p.drop(DropFEC)
			}
			return false
		}
		p.sent.Add(uint64(len(data)))
		return true
	}
	var sent bool
	// Защищаем также сегменты TCP до срабатывания
	// классификатора (2,5 с). Сам класс и очередь остаются Normal.
	if bulk {
		sent = p.path.bulk.Send(b, loss, send)
		if !sent && ordered {
			sent = send(b)
		}
	} else {
		sent = send(b)
	}
	pkt.Datagram = sent
	if !sent && p.Wide() {
		p.path.blocked.Store(true)
	}
	return sent
}

func (p *TunPackets) probes(ctx context.Context) {
	ticker := time.NewTicker(probePeriod)
	defer ticker.Stop()
	var buf [probeSize]byte
	buf[0] = dgProbe
	for ctx.Err() == nil {
		n := p.path.probe.Add(1)
		if n-p.path.echo.Load() > 4 {
			p.path.blocked.Store(true)
		}
		binary.BigEndian.PutUint64(buf[1:], n)
		data, err := p.seal(nil, buf[:])
		if err != nil || p.nc.(DatagramConn).SendDatagram(data) != nil {
			p.path.blocked.Store(true)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (d *datagramPath) observe(w *replayWindow, now time.Time) uint16 {
	top := w.top
	if d.since.IsZero() || now.Sub(d.since) > 3*time.Second {
		d.since, d.last, d.delivered, d.estimate = now, top, 0, 0
	} else if span := top - d.last; span >= 128 && now.Sub(d.since) >= probePeriod {
		// Не учитывать хвост окна, в котором ещё может идти перестановка.
		// Переносим уже дошедшие номера в следующую выборку.
		tail := min(uint64(1024), span/4)
		var carry uint64
		for n := top; n > top-tail; n-- {
			if !w.check(n) {
				carry++
			}
		}
		span -= tail
		got := d.delivered - min(d.delivered, carry)
		missed := span - min(span, got)
		value := uint16(1 + 1000*missed/span)
		if d.estimate > 1 {
			value = (3*d.estimate + value) / 4
		}
		d.estimate = value
		d.last, d.delivered, d.since = top-tail, carry, now
	}
	return d.estimate
}

// Проба и эхо принадлежат только этому IK и проходят проверку повтора.
// Они не активируют запасной слот хаба и не входят в трафик xlink.
func (p *TunPackets) control(b []byte) bool {
	d := &p.path
	d.delivered++
	if len(b) == probeSize && b[0] == dgProbe {
		var reply [11]byte
		reply[0] = dgEcho
		copy(reply[1:9], b[1:9])
		binary.BigEndian.PutUint16(reply[9:], d.observe(&p.keys.replay, time.Now()))
		p.sendMu.Lock()
		p.enqueue(reply[:], p.high)
		p.sendMu.Unlock()
		return true
	}
	if len(b) == 11 && b[0] == dgEcho {
		n := binary.BigEndian.Uint64(b[1:])
		loss := binary.BigEndian.Uint16(b[9:])
		if top := d.probe.Load(); n > d.echo.Load() && n <= top && top-n < 4 && loss <= 1001 {
			d.measured.Store(uint32(loss))
			if c, ok := p.nc.(interface{ SetDatagramLoss(uint32) }); ok {
				c.SetDatagramLoss(uint32(loss))
			}
			d.echo.Store(n)
			d.blocked.Store(false)
		}
		return true
	}
	return false
}
