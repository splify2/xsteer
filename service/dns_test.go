package service

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestDNSCache(t *testing.T) {
	q := []byte{12, 34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1}
	r := append(append([]byte{}, q...), 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 127, 0, 0, 7)
	r[2] = 0x81
	r[7] = 1
	c := Cache{}
	now := time.Unix(1000, 0)
	c.Remember(q, r, now)
	q[0] = 23
	hit := c.Lookup(q, now.Add(time.Second))
	if len(hit) != len(r) || hit[0] != 23 || binary.BigEndian.Uint32(hit[25:]) != 9 {
		t.Fatalf("ответ %x", hit)
	}
	if c.Lookup(q, now.Add(10*time.Second)) != nil || Answer(q, r) {
		t.Fatal("старый ответ или неверный ID")
	}
	q[0] = 12
	q[13] = 'b'
	if Answer(q, r) {
		t.Fatal("ответ на другой вопрос")
	}
	q[12] = 0xc0
	if Question(q) != 0 {
		t.Fatal("сжатый вопрос")
	}
}
func FuzzQuestion(f *testing.F) {
	f.Add([]byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1}, []byte{})
	f.Fuzz(func(t *testing.T, q, r []byte) {
		if Question(q) > len(q) {
			t.Fatal("длина вопроса")
		}
		c := Cache{}
		c.Remember(q, r, time.Unix(0, 0))
		c.Lookup(q, time.Unix(0, 0))
	})
}
