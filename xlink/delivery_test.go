package xlink

import (
	"math"
	"testing"
)

func TestDelivery(t *testing.T) {
	for _, d := range []Delivery{{Mode: "system"}, {Mode: "bbr", Requested: 1300}, {Mode: "brutal", Requested: 100000, Target: 30000, Delivered: 29000, Loss: 130}} {
		b := d.Append(nil)
		if got, ok := ReadDelivery(append(b, []byte("XSN5")...)); !ok || got != d {
			t.Fatal(got)
		}
		if _, ok := ReadDelivery(b[:16]); ok {
			t.Fatal("неполное измерение")
		}
		b[16] = 3
		if _, ok := ReadDelivery(b); ok {
			t.Fatal("неизвестный контроллер")
		}
	}
	for _, d := range []Delivery{{Mode: "brutal"}, {Mode: "bbr", Requested: 5, Target: 5}, {Mode: "bbr", Loss: 1001}, {Mode: "brutal", Requested: 9, Target: 10}} {
		if _, ok := ReadDelivery(d.Append(nil)); ok {
			t.Fatal(d)
		}
	}
	if Limit(0, math.MaxUint64) != math.MaxUint32 || Limit(2500, 125000) != 1000 || Limit(500, 125000) != 500 {
		t.Fatal("пересчёт байт/с в кбит/с")
	}
}
