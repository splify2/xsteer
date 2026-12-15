package quic

import (
	"context"
	"sync"

	"github.com/sagernet/quic-go/internal/utils"
	"github.com/sagernet/quic-go/internal/utils/ringbuffer"
	"github.com/sagernet/quic-go/internal/wire"
)

const (
	maxDatagramSendQueueLen = 32
	maxDatagramRcvQueueLen  = 128
)

type datagramQueue struct {
	sendLimit int
	sendMx    sync.Mutex
	sendQueue ringbuffer.RingBuffer[*wire.DatagramFrame]
	sent      chan struct{} // used to notify Add that a datagram was dequeued

	rcvLimit int
	rcvMx    sync.Mutex
	rcvQueue [][]byte
	rcvd     chan struct{} // used to notify Receive that a new datagram was received

	closeErr error
	closed   chan struct{}

	hasData func()

	logger utils.Logger
}

func newDatagramQueue(hasData func(), logger utils.Logger) *datagramQueue {
	return &datagramQueue{
		hasData:   hasData,
		rcvLimit:  maxDatagramRcvQueueLen,
		sendLimit: maxDatagramSendQueueLen,
		rcvd:      make(chan struct{}, 1),
		sent:      make(chan struct{}, 1),
		closed:    make(chan struct{}),
		logger:    logger,
	}
}

// Add queues a new DATAGRAM frame for sending.
// Up to 32 DATAGRAM frames will be queued.
// Once that limit is reached, Add blocks until the queue size has reduced.
func (h *datagramQueue) Add(f *wire.DatagramFrame) error {
	h.sendMx.Lock()

	for {
		if h.sendQueue.Len() < h.sendLimit {
			h.sendQueue.PushBack(f)
			h.sendMx.Unlock()
			h.hasData()
			return nil
		}
		select {
		case <-h.sent: // drain the queue so we don't loop immediately
		default:
		}
		h.sendMx.Unlock()
		select {
		case <-h.closed:
			return h.closeErr
		case <-h.sent:
		}
		h.sendMx.Lock()
	}
}

// Peek gets the next DATAGRAM frame for sending.
// If actually sent out, Pop needs to be called before the next call to Peek.
func (h *datagramQueue) Peek() *wire.DatagramFrame {
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	if h.sendQueue.Empty() {
		return nil
	}
	return h.sendQueue.PeekFront()
}

func (h *datagramQueue) Pop() {
	h.sendMx.Lock()
	defer h.sendMx.Unlock()
	_ = h.sendQueue.PopFront()
	select {
	case h.sent <- struct{}{}:
	default:
	}
}

// HandleDatagramFrame handles a received DATAGRAM frame.
func (h *datagramQueue) HandleDatagramFrame(f *wire.DatagramFrame) {
	data := make([]byte, len(f.Data))
	copy(data, f.Data)
	var queued bool
	h.rcvMx.Lock()
	if len(h.rcvQueue) < h.rcvLimit {
		h.rcvQueue = append(h.rcvQueue, data)
		queued = true
		select {
		case h.rcvd <- struct{}{}:
		default:
		}
	}
	h.rcvMx.Unlock()
	if !queued && h.logger.Debug() {
		h.logger.Debugf("Discarding received DATAGRAM frame (%d bytes payload)", len(f.Data))
	}
}

// Receive gets a received DATAGRAM frame.
func (h *datagramQueue) Receive(ctx context.Context) ([]byte, error) {
	for {
		if data := h.tryReceive(); data != nil {
			return data, nil
		}
		select {
		case <-h.rcvd:
			continue
		case <-h.closed:
			return nil, h.closeErr
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (h *datagramQueue) CloseWithError(e error) {
	h.closeErr = e
	close(h.closed)
}

// EnableDatagramWindow is opt-in. The stream and handshake keep their
// existing flow control and packet number spaces.
func (c *Conn) EnableDatagramWindow() {
	if q := c.datagramQueue; q != nil {
		q.sendMx.Lock()
		q.sendLimit = 8
		q.sendMx.Unlock()
		q.rcvMx.Lock()
		q.rcvLimit = 1024
		q.rcvMx.Unlock()
		c.receivedPacketHandler.RetainDatagrams()
	}
}

// TryReceiveDatagram returns nil if there is no queued DATAGRAM.
func (c *Conn) TryReceiveDatagram() []byte {
	if c.datagramQueue == nil {
		return nil
	}
	return c.datagramQueue.tryReceive()
}

func (h *datagramQueue) tryReceive() []byte {
	h.rcvMx.Lock()
	defer h.rcvMx.Unlock()
	if len(h.rcvQueue) == 0 {
		return nil
	}
	data := h.rcvQueue[0]
	h.rcvQueue[0] = nil
	h.rcvQueue = h.rcvQueue[1:]
	return data
}
