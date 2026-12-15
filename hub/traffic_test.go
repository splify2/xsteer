package hub

import "testing"

func TestXLossStripeBulk(t *testing.T) {
	ip := make([]byte, 20)
	ip[0], ip[9] = 0x45, 6
	if stripeBulk(ip, 0, true) || !stripeBulk(ip, 0, false) {
		t.Fatal("распределение TCP по общему или разным каналам")
	}
	for _, shared := range []bool{false, true} {
		if stripeBulk(ip, 1, shared) || !stripeBulk(ip, 2, shared) {
			t.Fatal("явное число путей")
		}
	}
	ip[9] = 17
	if !stripeBulk(ip, 0, true) {
		t.Fatal("UDP должен сохранить 07")
	}
}
