package invite

import "testing"

func TestMayNeedPIN(t *testing.T) {
	for _, pin := range []string{"", "0123"} {
		link, err := Seal(Bootstrap, []byte("body"), pin)
		if err != nil || MayNeedPIN(link) != (pin != "") || MayNeedPIN(link[:len(link)-1]) || MayNeedPIN("xs2://garbage") {
			t.Fatal("проверка PIN", err)
		}
	}
}
