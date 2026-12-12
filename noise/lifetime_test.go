package noise

import "testing"

func TestKeyLifetime(t *testing.T) {
	h := HS{aead: AEADAES128}
	for _, method := range []string{"mix", "wipe", "split"} {
		if err := h.mixKey([]byte{1}); err != nil {
			t.Fatal(err)
		}
		prev := h.k
		switch method {
		case "mix":
			if err := h.mixKey([]byte{2}); err != nil {
				t.Fatal(err)
			}
		case "wipe":
			h.Wipe()
			h.aead = AEADAES128
		case "split":
			a, b, e := h.split()
			if e != nil {
				t.Fatal(e)
			}
			a.Close()
			b.Close()
			if a.root != [32]byte{} || b.root != [32]byte{} {
				t.Error("сохранились корни эпох")
			}
		}
		if prev.aead != nil {
			t.Error(method, "не закрыт ключ шага")
		}
	}
}
