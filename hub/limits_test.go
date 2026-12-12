package hub

import "testing"

func TestHandshakeSlots(t *testing.T) {
	h := &Hub{}
	for range pendingMax {
		release, ok := h.reserveHandshake()
		if !ok {
			t.Fatal("ранний отказ")
		}
		defer release()
	}
	if _, ok := h.reserveHandshake(); ok {
		t.Fatal("предел превышен")
	}
	h2 := &Hub{}
	release, _ := h2.reserveHandshake()
	release()
	release()
	if h2.handshakes.Load() != 0 {
		t.Fatal("двойной возврат слота")
	}
}
