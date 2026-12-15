package qos

import (
	"encoding/binary"
	"slices"
	"sync"
	"time"
)

type pending struct {
	data []byte
	at   time.Time
}
type orderedFlow struct {
	next   uint32
	last   time.Time
	buffer map[uint32]pending
}
type Reorder struct {
	mu       sync.Mutex
	flows    map[uint32]*orderedFlow
	buffered int
	next     time.Time
	wake     chan struct{}
}

func (r *Reorder) Push(b []byte, now time.Time, emit func([]byte)) bool {
	if len(b) < 29 || len(b) > 2048 || b[0] != Ordered || b[9]>>4 != 4 {
		return false
	}
	id, seq := binary.BigEndian.Uint32(b[1:]), binary.BigEndian.Uint32(b[5:])
	if seq == 0 {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	f := r.flows[id]
	if f == nil {
		if len(r.flows) >= 1024 {
			return false
		}
		if r.flows == nil {
			r.flows = make(map[uint32]*orderedFlow)
		}
		f = &orderedFlow{next: 1, buffer: make(map[uint32]pending)}
		r.flows[id] = f
		r.schedule(now.Add(30 * time.Second))
	}
	f.last = now
	if seq < f.next || f.buffer[seq].data != nil {
		return false
	}
	if seq == f.next {
		emit(b[9:])
		f.advance()
		r.drain(f, emit)
		return true
	}
	if len(f.buffer) >= 256 || r.buffered >= 2048 {
		return false
	}
	f.buffer[seq] = pending{append([]byte(nil), b[9:]...), now}
	r.buffered++
	r.schedule(now.Add(40 * time.Millisecond))
	return true
}
func (f *orderedFlow) advance() {
	// Старый отправитель после максимума пропускает номер 0.
	f.next++
	if f.next == 0 {
		f.next = 1
	}
}

func (r *Reorder) drain(f *orderedFlow, emit func([]byte)) {
	for {
		p, ok := f.buffer[f.next]
		if !ok {
			return
		}
		delete(f.buffer, f.next)
		r.buffered--
		f.advance()
		emit(p.data)
	}
}

// Единственный таймер обслуживает все пути. Канал сообщает, что срок
// стал ближе. Проверка next и подписка выполняются под одним замком.
func (r *Reorder) Deadline() (time.Time, <-chan struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.wake == nil {
		r.wake = make(chan struct{}, 1)
	}
	return r.next, r.wake
}

func (r *Reorder) schedule(at time.Time) {
	if r.next.IsZero() || at.Before(r.next) {
		r.next = at
		select {
		case r.wake <- struct{}{}:
		default:
		}
	}
}

func (r *Reorder) Tick(now time.Time, emit func([]byte)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.next.IsZero() || now.Before(r.next) {
		return
	}
	var next time.Time
	earlier := func(at time.Time) {
		if next.IsZero() || at.Before(next) {
			next = at
		}
	}
	for id, f := range r.flows {
		// При нескольких пропусках выпускаем все участки вплоть до
		// последнего просроченного номера, сохраняя порядок.
		var last uint32
		for i, p := range f.buffer {
			if now.Sub(p.at) >= 40*time.Millisecond {
				last = max(last, i)
			}
		}
		if last != 0 {
			var seq [256]uint32
			keys := seq[:0]
			for i := range f.buffer {
				if i <= last {
					keys = append(keys, i)
				}
			}
			slices.Sort(keys)
			for _, i := range keys {
				if i >= f.next {
					f.next = i
					r.drain(f, emit)
				}
			}
		}
		if len(f.buffer) == 0 {
			expiry := f.last.Add(30 * time.Second)
			if now.Before(expiry) {
				earlier(expiry)
			} else {
				delete(r.flows, id)
			}
			continue
		}
		for _, p := range f.buffer {
			earlier(p.at.Add(40 * time.Millisecond))
		}
	}
	r.next = next
}
