package qos

import (
	"encoding/binary"
	"slices"
	"sync"
	"time"
)

// За 40 мс при 1 Гбит/с могут прийти 3500 полноразмерных сегментов.
const reorderLimit = 4096

type pending struct {
	data []byte
	at   time.Time
}
type orderedFlow struct {
	next    uint32
	last    time.Time
	buffer  map[uint32]pending
	missing [reorderLimit / 64]uint64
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
	if seq < f.next {
		// Только отсутствовавший номер TCP можно передать поздно:
		// стек сам сопоставит его с уже полученными байтами.
		word, bit := &f.missing[seq%reorderLimit/64], uint64(1)<<(seq%64)
		if b[18] != 6 || f.next-seq > reorderLimit || *word&bit == 0 {
			return false
		}
		*word &^= bit
		emit(b[9:])
		return true
	}
	if f.buffer[seq].data != nil {
		return false
	}
	if seq == f.next {
		emit(b[9:])
		f.advance(f.next)
		r.drain(f, emit)
		return true
	}
	if r.buffered >= reorderLimit {
		return false
	}
	f.buffer[seq] = pending{append([]byte(nil), b[9:]...), now}
	r.buffered++
	return true
}

// Кольцо пропущенных номеров. Даже большой скачок счётчика не
// должен требовать обхода всех промежуточных номеров.
func (f *orderedFlow) advance(seq uint32) {
	if seq-f.next >= reorderLimit {
		for i := range f.missing {
			f.missing[i] = ^uint64(0)
		}
	} else {
		for i := f.next; i < seq; i++ {
			f.missing[i%reorderLimit/64] |= uint64(1) << (i % 64)
		}
	}
	f.missing[seq%reorderLimit/64] &^= uint64(1) << (seq % 64)
	f.next = seq + 1
}

func (r *Reorder) drain(f *orderedFlow, emit func([]byte)) {
	for {
		p, ok := f.buffer[f.next]
		if !ok {
			return
		}
		delete(f.buffer, f.next)
		r.buffered--
		f.advance(f.next)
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
		var through uint32
		for i, p := range f.buffer {
			timeout := 40 * time.Millisecond
			if p.data[9] == 6 {
				timeout = 150 * time.Millisecond
			}
			if now.Sub(p.at) >= timeout {
				through = max(through, i)
			}
		}
		if through != 0 {
			// Пропускаем все просроченные разрывы за один тик.
			ready := make([]uint32, 0, len(f.buffer))
			for i := range f.buffer {
				if i <= through {
					ready = append(ready, i)
				}
			}
			slices.Sort(ready)
			for _, i := range ready {
				emit(f.buffer[i].data)
				f.advance(i)
				delete(f.buffer, i)
				r.buffered--
			}
			r.drain(f, emit)
		}
	}
	r.sweep = now.Add(time.Second)
}
