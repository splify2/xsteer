package desktop

import "testing"

func TestReceiveSetting(t *testing.T) {
	for _, v := range []uint32{0, 1, 10, 250, 1000, 22500, 10000000} {
		if n, e := parseReceive(ReceiveText(v)); e != nil || n != v {
			t.Fatal(v, n, e)
		}
	}
	for _, s := range []string{"", "0", "NaN", "-1", "1.0001", "1e3", "10000,1"} {
		if _, e := parseReceive(s); e == nil {
			t.Fatal(s)
		}
	}
}
