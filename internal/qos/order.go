package qos

import (
	"encoding/binary"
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
	sweep    time.Time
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
	}
	f.last = now
	if seq < f.next || f.buffer[seq].data != nil {
		return false
	}
	if seq == f.next {
		emit(b[9:])
		f.next++
		r.drain(f, emit)
		return true
	}
	if len(f.buffer) >= 256 || r.buffered >= 2048 {
		return false
	}
	f.buffer[seq] = pending{append([]byte(nil), b[9:]...), now}
	r.buffered++
	return true
}
func (r *Reorder) drain(f *orderedFlow, emit func([]byte)) {
	for {
		p, ok := f.buffer[f.next]
		if !ok {
			return
		}
		delete(f.buffer, f.next)
		r.buffered--
		f.next++
		emit(p.data)
	}
}
func (r *Reorder) Tick(now time.Time, emit func([]byte)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.buffered == 0 && now.Before(r.sweep) {
		return
	}
	for id, f := range r.flows {
		if len(f.buffer) == 0 && now.Sub(f.last) > 30*time.Second {
			delete(r.flows, id)
			continue
		}
		var low uint32
		expired := false
		for i, p := range f.buffer {
			if low == 0 || i < low {
				low = i
			}
			if now.Sub(p.at) >= 40*time.Millisecond {
				expired = true
			}
		}
		if expired {
			f.next = low
			r.drain(f, emit)
		}
	}
	r.sweep = now.Add(time.Second)
}
