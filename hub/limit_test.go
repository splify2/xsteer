package hub

import "testing"

func TestDeviceLimit(t *testing.T) {
	var h Hub
	for i := 0; i < 4; i++ {
		if !h.reserve(1) {
			t.Fatal(i)
		}
	}
	if h.reserve(1) || !h.reserve(2) {
		t.Fatal("лимит")
	}
	h.connections[1].Add(-1)
	if !h.reserve(1) {
		t.Fatal("освобождение")
	}
}

func TestReplacementLimit(t *testing.T) {
	var h Hub
	for i := 0; i < 4; i++ {
		if !h.reserve(0) {
			t.Fatal(i)
		}
	}
	if h.reserveChannel(0, 0, true) {
		t.Fatal("нет старого слота")
	}
	h.slots(0)[0].Store(&session{})
	if h.reserveChannel(0, 0, false) || !h.reserveChannel(0, 0, true) || h.reserveChannel(0, 0, true) {
		t.Fatal("лимит замены")
	}
}
