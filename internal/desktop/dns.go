package desktop

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"time"

	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/service"
)

// Один канал принадлежит одному обработчику. Ошибка xdns закрывает канал,
// открытых запросов системному резолверу при этом нет.
type resolver struct {
	p     Profile
	ctl   Control
	mu    sync.Mutex
	ch    *channel
	cache service.Cache
}

func (r *resolver) close() {
	if r.ch != nil {
		r.ch.close()
		r.ch = nil
	}
}

func (r *resolver) query(ctx context.Context, q []byte) []byte {
	if service.Question(q) == 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if ctx.Err() != nil {
		return nil
	}
	if r.ch != nil && r.ch.Channel.Valid() {
		if reply := r.cache.Lookup(q, time.Now()); reply != nil {
			return reply
		}
	}
	for range 2 {
		if r.ch == nil {
			var e error
			r.ch, e = r.p.connect(ctx, noise.Channel{Mask: provider.DNS}, r.ctl)
			if e != nil {
				return nil
			}
		}
		r.ch.conn.SetDeadline(time.Now().Add(3 * time.Second))
		b, e := service.Query(r.ch.Session, q)
		if e == nil {
			r.cache.Remember(q, b, time.Now())
			return append([]byte(nil), b...)
		}
		r.close()
	}
	return nil
}

// StartDNS проверяет доступность защищённого канала до настройки интерфейса.
// Возвращённая функция дожидается закрытия обоих слушателей и ключей.
func StartDNS(parent context.Context, p Profile, ctl Control, addr string) (func(), error) {
	return startDNS(parent, addr, &resolver{p: p, ctl: ctl, cache: service.Cache{}})
}

func startDNS(parent context.Context, addr string, r *resolver) (func(), error) {
	ctx, cancel := context.WithCancel(parent)
	udp, e := net.ListenPacket("udp4", addr)
	if e != nil {
		cancel()
		return nil, e
	}
	tcp, e := net.Listen("tcp4", addr)
	if e != nil {
		udp.Close()
		cancel()
		return nil, e
	}

	r.ch, e = r.p.connect(ctx, noise.Channel{Mask: provider.DNS}, r.ctl)
	if e != nil {
		udp.Close()
		tcp.Close()
		cancel()
		return nil, e
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		var buf [4097]byte
		for {
			n, from, e := udp.ReadFrom(buf[:])
			if e != nil {
				return
			}
			if reply := r.query(ctx, buf[:n]); reply != nil {
				udp.WriteTo(reply, from)
			}
		}
	})
	wg.Go(func() {
		slots := make(chan struct{}, 8)
		for {
			c, e := tcp.Accept()
			if e != nil {
				return
			}
			select {
			case slots <- struct{}{}:
			default:
				c.Close()
				continue
			}
			wg.Go(func() {
				defer func() { <-slots; c.Close() }()
				closeOnCancel := context.AfterFunc(ctx, func() { c.Close() })
				defer closeOnCancel()
				c.SetDeadline(time.Now().Add(6 * time.Second))
				var size [2]byte
				if _, e := io.ReadFull(c, size[:]); e != nil {
					return
				}
				n := binary.BigEndian.Uint16(size[:])
				if n > 4096 {
					return
				}
				q := make([]byte, n)
				if _, e := io.ReadFull(c, q); e != nil {
					return
				}
				if reply := r.query(ctx, q); reply != nil {
					c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...))
				}
			})
		}
	})
	return func() { cancel(); udp.Close(); tcp.Close(); wg.Wait(); r.close() }, nil
}
