package route

import "testing"

func TestFirstFragment(t *testing.T) {
	p := make([]byte, 48)
	p[0], p[3], p[6], p[9], p[32], p[33] = 0x45, 48, 0x20, 6, 0x70, 2
	copy(p[40:], []byte{2, 4, 0x05, 0xb4})
	if MSSClamp(p, 1200) {
		t.Error("изменили первый фрагмент")
	}
	first := FlowHash(p)
	p[6], p[7] = 0, 1
	if first != FlowHash(p) {
		t.Error("фрагменты ушли разными путями")
	}
}
