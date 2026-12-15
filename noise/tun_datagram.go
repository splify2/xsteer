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
	client         bool
	path           datagramPath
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
	legacyACK      chan queuedPacket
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
	keys.wide = hs.XLoss
	if hs.XLoss {
		if nc, ok := nc.(interface{ EnableXLoss() }); ok {
			nc.EnableXLoss()
		}
	}
	p := &TunPackets{client: hs.roleInit, fec: hs.ClassFlag&hs.Peer.Flags&FlagClasses != 0, high: make(chan queuedPacket, 16), nc: nc, keys: keys, legacyACK: make(chan queuedPacket, 4), drop: drop}
	if hs.XLoss {
		if peer, ok := nc.RemoteAddr().(*net.UDPAddr); ok {
			p.path.peerIP = peer.AddrPort().Addr().Unmap()
		}
	}
	return p, nil
}

func (p *TunPackets) SetCounters(c *qos.Counters) {
	if p != nil {
		p.counters = c
	}
}
func (p *TunPackets) Priority(b []byte) bool {
	if p == nil || len(b) > p.MTU() || p.path.blocked.Load() || wire.FrameKind(b) != wire.KindIPv4 {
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
		if p.Wide() {
			return false
		} // в отдельную полосу ACK писателя
		now := time.Now()
		if now.Before(p.ackBatchUntil) {
			return false
		}
		if len(p.legacyACK) >= cap(p.legacyACK) {
			p.ackBatchUntil = now.Add(50 * time.Millisecond)
			return false
		}
		p.enqueue(b, p.legacyACK)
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
			if b[0] != dgEcho {
				p.sent.Add(uint64(len(b)))
			}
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
	case v := <-p.legacyACK:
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
	case v := <-p.legacyACK:
		*burst = 0
		return v, true
	}
}

// Start запускается после проверки обоих Finished. Доставка использует тот
// же обработчик IP и те же проверки адресов, что и поток.
func (p *TunPackets) Start(ctx context.Context, deliver func([]byte)) {
	p.StartBatched(ctx, deliver, func() {})
}

// После первой датаграммы забираем лишь уже готовые. Одна отправка
// накопленных записей в TUN на серию, без ожидания следующего пакета.
func (p *TunPackets) StartBatched(ctx context.Context, deliver func([]byte), flush func()) {
	conn := p.nc.(DatagramConn)
	if p.Wide() {
		p.wg.Go(func() { p.probes(ctx) })
	}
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
		poll, pollOK := conn.(interface{ TryReceiveDatagram() []byte })
		dirty := false
		emit := func(b []byte) {
			if len(b) == 0 || b[0] == qos.Ordered && !p.client {
				p.drop(DropReceive)
				return
			}
			dirty = true
			deliver(b)
		}
		finish := func() {
			if dirty {
				flush()
				dirty = false
			}
		}
		for ctx.Err() == nil {
			var b []byte
			var err error
			if dec := p.path.decoder; dec != nil && !dec.Deadline().IsZero() {
				if !time.Now().Before(dec.Deadline()) {
					dec.Expire(time.Now(), p.counters, emit)
					finish()
					continue
				}
				wait, cancel := context.WithDeadline(ctx, dec.Deadline())
				b, err = conn.ReceiveDatagram(wait)
				cancel()
				if err == context.DeadlineExceeded {
					dec.Expire(time.Now(), p.counters, emit)
					finish()
					continue
				}
			} else {
				b, err = conn.ReceiveDatagram(ctx)
			}
			if err != nil {
				p.nc.Close()
				return
			}
			p.receive(b, emit)
			for i := 1; i < 16 && pollOK; i++ {
				next := poll.TryReceiveDatagram()
				if next == nil {
					break
				}
				p.receive(next, emit)
			}
			finish()
		}
	})
}

func (p *TunPackets) receive(b []byte, deliver func([]byte)) {
	packet, err := p.keys.Open(b)
	if err == nil && p.Wide() && len(packet) > 0 {
		if p.control(packet) {
			return
		}
		if packet[0] == wire.CtlBatch {
			var frames [wire.BatchFramesMax][]byte
			count, valid := 0, true
			if len(packet) > XLossMTU || !wire.BatchIter(packet, func(b []byte) {
				valid = valid && qos.PureACK(b)
				frames[count] = b
				count++
			}) || !valid {
				p.drop(DropReceive)
			} else {
				for _, b := range frames[:count] {
					deliver(b)
				}
				p.received.Add(uint64(len(packet)))
			}
			return
		}
		if packet[0] == qos.BulkRepair && p.counters != nil {
			if p.path.decoder == nil {
				p.path.decoder = new(qos.BulkDecoder)
			}
			if p.path.decoder.Receive(packet, time.Now(), p.counters, deliver) {
				p.received.Add(uint64(len(packet)))
			} else {
				p.drop(DropFEC)
			}
			return
		}
		if packet[0] == qos.Ordered && len(packet) >= 29 && len(packet) <= XLossMTU+9 && packet[9]>>4 == 4 && p.client {
			p.received.Add(uint64(len(packet)))
			deliver(packet)
			return
		}
	}
	if err == nil && p.fec && p.counters != nil && len(packet) > 0 && packet[0] == qos.Repair {
		if p.decoder.Receive(packet, time.Now(), p.counters, deliver) {
			p.received.Add(uint64(len(packet)))
		} else {
			p.drop(DropFEC)
		}
		return
	}
	if err != nil || len(packet) > p.MTU() || wire.FrameKind(packet) != wire.KindIPv4 {
		p.drop(DropReceive)
		return
	}
	p.received.Add(uint64(len(packet)))
	deliver(packet)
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
		if p.path.decoder != nil {
			p.path.decoder.Flush(p.counters)
		}
	}
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	p.closed = true
	p.keys.Close()
}
