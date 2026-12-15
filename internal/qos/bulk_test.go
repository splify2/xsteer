package qos

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/bits"
	"testing"
	"time"
)

func bulkRows(t *testing.T, e *BulkEncoder, loss uint32) [][]byte {
	t.Helper()
	var rows [][]byte
	for i := range int(BulkGroup(loss)) {
		b := packet(1200-i*51, 6, false)
		b[4] = byte(i)
		if i%2 == 0 {
			b = append([]byte{Ordered, 0, 0, 0, 1, 0, 0, 0, byte(i + 1)}, b...)
		}
		if !e.Send(b, loss, func(row []byte) bool { rows = append(rows, bytes.Clone(row)); return true }) {
			t.Fatal("отказ отправки")
		}
	}
	return rows
}

func TestBulkErasures(t *testing.T) {
	now := time.Unix(1, 0)
	var d BulkDecoder
	for _, loss := range []uint32{10, 30} {
		rows := bulkRows(t, new(BulkEncoder), loss)
		k := int(BulkGroup(loss))
		if len(rows) != k+3 {
			t.Fatal(len(rows))
		}
		for lost := range 1 << len(rows) {
			if bits.OnesCount(uint(lost)) > 3 {
				continue
			}
			var stats Counters
			next := 0
			emit := func(b []byte) {
				if next >= k || !bytes.Equal(b, rows[next][9:]) {
					t.Fatalf("k=%d, пропуски %b, оригинал %d", k, lost, next)
				}
				next++
			}
			for i, r := range rows {
				if lost&(1<<i) == 0 && !d.Receive(r, now, &stats, emit) {
					t.Fatalf("k=%d, пропуски %b, строка %d", k, lost, i)
				}
			}
			if next != k {
				t.Fatalf("k=%d, пропуски %b, получено %d", k, lost, next)
			}
			d.Flush(&stats)
			if stats.Before.Load() != uint64(bits.OnesCount(uint(lost&(1<<k-1)))) || stats.Recovered.Load() != stats.Before.Load() {
				t.Fatal("учёт потерь", lost)
			}
		}
	}
}

func TestBulkDeadlineAndReorder(t *testing.T) {
	var e BulkEncoder
	a, b, c := bulkRows(t, &e, 30), bulkRows(t, &e, 30), bulkRows(t, &e, 30)
	var d BulkDecoder
	var stats Counters
	now := time.Unix(1, 0)
	n := 0
	emit := func([]byte) { n++ }
	get := func(row []byte) {
		if !d.Receive(row, now, &stats, emit) {
			t.Fatal("отвергнута строка", row[:7])
		}
	}
	get(a[0])
	get(c[2])
	get(a[2])
	if n != 1 || d.Deadline() != now.Add(35*time.Millisecond) {
		t.Fatal(n, d.Deadline())
	}
	d.Expire(now.Add(35*time.Millisecond), &stats, emit)
	if n != 2 {
		t.Fatal(n)
	}
	get(b[0])
	get(c[0])
	get(c[1])
	for _, r := range c[4:] {
		get(r)
	}
	get(c[3]) // запоздалый оригинал после восстановления
	if n != 11 || !d.Deadline().IsZero() {
		t.Fatal(n)
	}
	if d.Receive(c[3], now, &stats, emit) {
		t.Fatal("повтор")
	}
	for _, i := range []int{0, 5, 6, 7, 9, 11} {
		r := bytes.Clone(a[1])
		r[i] ^= 0xff
		if d.Receive(r, now, &stats, emit) {
			t.Fatal("повреждён заголовок", i)
		}
	}
}

func TestBulkWire(t *testing.T) {
	var e BulkEncoder
	var rows [][]byte
	send := func(b []byte) bool { rows = append(rows, bytes.Clone(b)); return true }
	for i := range 8 {
		b := make([]byte, 20)
		b[0], b[3], b[4] = 0x45, 20, byte(i)
		if !e.Send(b, 30, send) {
			t.Fatal(i)
		}
	}
	expected := []string{"0b00000001000800144500001400000000000000000000000000000000", "0b00000001080800000000000000000000000000000000000000000000", "0b00000001090800a0120000a028000000000000000000000000000000", "0b000000010a080069900000699d000000000000000000000000000000"}
	for j, i := range []int{0, 8, 9, 10} {
		if hex.EncodeToString(rows[i]) != expected[j] {
			t.Fatalf("строка %d", i)
		}
	}
	rows = nil
	if !e.Send(packet(40, 6, false), 0, send) || len(rows) != 1 || rows[0][0] != 0x45 {
		t.Fatal("лишняя FEC на чистом пути")
	}
	if e.Send(packet(40, 6, false), 10, func([]byte) bool { return false }) || !e.Idle() {
		t.Fatal("отказ")
	}
	e.Send(packet(40, 6, false), 10, send)
	if binary.BigEndian.Uint32(rows[1][1:]) != 3 || rows[1][5] != 0 {
		t.Fatal("повтор группы после отказа")
	}
}
