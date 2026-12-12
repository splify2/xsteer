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
