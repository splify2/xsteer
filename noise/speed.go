package noise

import (
	"crypto/rand"
	"sync"
	"time"
)

var speed [2]struct {
	sync.Once
	rate uint32
}

// Отдельный случайный ключ. Замер не расходует счётчик живой сессии.
func CipherKbps(kind AEAD) uint32 {
	s := &speed[kind]
	s.Do(func() {
		var key [32]byte
		rand.Read(key[:])
		k, e := newKeys(kind, keyLen(kind, key[:]), make([]byte, 12))
		clear(key[:])
		if e != nil {
			return
		}
		defer k.Close()
		var buf [1400 + 16]byte
		start := time.Now()
		for i := uint64(1); i <= 512; i++ {
			if _, e = k.Seal(buf[:], 1400, nil, i); e != nil {
				return
			}
			if i%16 == 0 && (i == 512 || time.Since(start) >= 3*time.Millisecond) {
				s.rate = uint32(i * 1400 * 8000 / uint64(max(int64(1), time.Since(start).Microseconds())))
				break
			}
		}
	})
	return s.rate
}
