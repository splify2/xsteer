package noise

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/splify2/xsteer/internal/qos"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/wire"
)

const flagTunDatagram = 0x20
const FlagClasses byte = 0x80

func CanDatagram(nc net.Conn) bool {
	d, ok := nc.(interface {
		DatagramConn
		SupportsDatagrams() bool
	})
	return ok && d.SupportsDatagrams()
}

func (hs *HS) datagramFlag() byte {
	if hs.Provider && hs.TunDatagrams {
		return flagTunDatagram
	}
	return 0
}

type queuedPacket struct {
	sealed []byte
	at     time.Time
}

type DropReason byte

const (
	DropSend DropReason = iota
	DropReceive
	DropFEC
)

// Две очереди на направление передачи. Запись в QUIC может блокироваться:
// она выполняется вне замков сессии и не удерживает отправителя другого пира.
type TunPackets struct {
	sendMu         sync.Mutex
	ackBatchUntil  time.Time
	closed         bool
	counters       *qos.Counters
	fec            bool
	encoder        qos.Encoder
	decoder        qos.Decoder
	Loss           atomic.Uint32
	high           chan queuedPacket
	nc             net.Conn
	keys           *Datagrams
	out            chan queuedPacket
	drop           func(DropReason)
	wg             sync.WaitGroup
	sent, received atomic.Uint64
}

func (hs *HS) NewTunPackets(nc net.Conn, tx, rx *Keys, ch Channel, drop func()) (*TunPackets, error) {
	return hs.NewTunPacketsWithStats(nc, tx, rx, ch, func(DropReason) { drop() })
}

func (hs *HS) NewTunPacketsWithStats(nc net.Conn, tx, rx *Keys, ch Channel, drop func(DropReason)) (*TunPackets, error) {
	if hs.Peer.Flags&hs.datagramFlag() == 0 {
		return nil, nil
	}
	if ch.Mask != provider.Tun || (ch.Mode != 0 && ch.Mode != PathMode) || !ch.Valid() || !CanDatagram(nc) {
		return nil, ErrChannel
	}
	keys, err := deriveDatagrams(tx, rx, ch, 1, "xsteer/2 xtun datagram")
	if err != nil {
		return nil, err
	}
	return &TunPackets{fec: hs.ClassFlag&hs.Peer.Flags&FlagClasses != 0, high: make(chan queuedPacket, 16), nc: nc, keys: keys, out: make(chan queuedPacket, 32), drop: drop}, nil
}

// Send возвращает false для записей, которые нужно везти потоком. Срочные
// отправители сериализуют только шифрование DATAGRAM, отдельно от потока.
func (p *TunPackets) Send(b []byte) bool {
	if p == nil || len(b) > DatagramMax || wire.FrameKind(b) != wire.KindIPv4 {
		return false
	}
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	if p.closed {
		return true
	}
	// Только sendMu позволяет публиковать DATAGRAM. Если места нет,
	// оставляем кадр вызывающему для обычной записи потока. Номер
	// DATAGRAM не расходуется и дубликат в другом канале невозможен.
	if len(p.out) == cap(p.out) {
		return false
	}
	p.enqueue(b, p.out)
	return true
}
func (p *TunPackets) SetCounters(c *qos.Counters) {
	if p != nil {
		p.counters = c
	}
}
func (p *TunPackets) Priority(b []byte) bool {
	if p == nil || len(b) > DatagramMax || wire.FrameKind(b) != wire.KindIPv4 {
		return false
	}
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	if p.closed {
		return true
	}
	// Кумулятивные ACK приходят сериями. Не вытесняем игру из
	// срочной очереди и не включаем ACK в её группы FEC. При заполнении
	// возвращаем пакет писателю Fast, не расходуя номер DATAGRAM.
	if qos.PureACK(b) {
		now := time.Now()
		if now.Before(p.ackBatchUntil) {
			return false
		}
		if len(p.out) >= 4 {
			p.ackBatchUntil = now.Add(50 * time.Millisecond)
			return false
		}
		p.enqueue(b, p.out)
		return true
	}
	send := func(data []byte) { p.enqueue(data, p.high) }
	if p.fec {
		loss := p.Loss.Load()
		if local, ok := p.nc.(interface{ DatagramLoss() uint32 }); ok {
			loss = max(loss, local.DatagramLoss())
		}
		p.encoder.Send(b, loss, send)
	} else {
		send(b)
	}
	return true
}
func (p *TunPackets) enqueue(b []byte, q chan queuedPacket) {
	at := time.Now()
	sealed, e := p.keys.Seal(b)
	if e == nil {
		select {
		case q <- queuedPacket{sealed, at}:
			p.sent.Add(uint64(len(b)))
			return
		default:
		}
	}
	p.drop(DropSend)
}
func (p *TunPackets) next(ctx context.Context, burst *int) (queuedPacket, bool) {
	if *burst < 8 {
		select {
		case v := <-p.high:
			*burst++
			return v, true
		default:
		}
	}
	select {
	case v := <-p.out:
		*burst = 0
		return v, true
	default:
	}
	select {
	case <-ctx.Done():
		return queuedPacket{}, false
	case v := <-p.high:
		*burst++
		return v, true
	case v := <-p.out:
		*burst = 0
		return v, true
	}
}

// Start запускается после проверки обоих Finished. Доставка использует тот
// же обработчик IP и те же проверки адресов, что и поток.
func (p *TunPackets) Start(ctx context.Context, deliver func([]byte)) {
	conn := p.nc.(DatagramConn)
	p.wg.Go(func() {
		burst := 0
		for ctx.Err() == nil {
			q, ok := p.next(ctx, &burst)
			if !ok {
				return
			}
			ttl := 100 * time.Millisecond
			if burst != 0 {
				ttl = 40 * time.Millisecond
			}
			drop := time.Since(q.at) > ttl || !p.keys.ch.Valid() || conn.SendDatagram(q.sealed) != nil
			p.counters.Measure(qos.Datagram, q.at, time.Now())
			if drop {
				p.drop(DropSend)
			}
		}
	})
	p.wg.Go(func() {
		for ctx.Err() == nil {
			b, err := conn.ReceiveDatagram(ctx)
			if err != nil {
				p.nc.Close()
				return
			}
			packet, err := p.keys.Open(b)
			if err == nil && p.fec && p.counters != nil && len(packet) > 0 && packet[0] == qos.Repair {
				if p.decoder.Receive(packet, time.Now(), p.counters, deliver) {
					p.received.Add(uint64(len(packet)))
				} else {
					p.drop(DropFEC)
				}
				continue
			}
			if err != nil || wire.FrameKind(packet) != wire.KindIPv4 {
				p.drop(DropReceive)
				continue
			}
			p.received.Add(uint64(len(packet)))
			deliver(packet)
		}
	})
}

// Bytes дополняет позиции надёжного потока для отчётов xlink.
// Скорость считается по принятым байтам, отправленные задают верхнюю границу.
func (p *TunPackets) Bytes() (sent, received uint64) {
	if p == nil {
		return 0, 0
	}
	return p.sent.Load(), p.received.Load()
}

// Вызывается после отмены контекста и остановки отправителей.
func (p *TunPackets) Close() {
	p.nc.Close()
	p.wg.Wait()
	if p.counters != nil {
		p.decoder.Flush(p.counters)
	}
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	p.closed = true
	p.keys.Close()
}
