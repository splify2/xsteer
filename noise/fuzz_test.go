package noise

import (
	"bytes"
	"testing"
)

func FuzzHandshake(f *testing.F) {
	var sk [32]byte
	sk[0] = 42
	pk, err := pubOf(sk)
	if err != nil {
		f.Fatal(err)
	}
	var c, h HS
	c.Provider = true
	h.Provider = true
	hello, err := c.ClientHello([32]byte{11}, pk, "localhost", 1400, 0, true, true, nil)
	if err != nil {
		f.Fatal(err)
	}
	if err = h.ServerRead(sk, hello, nil); err != nil {
		f.Fatal(err)
	}
	resp, tx, rx, err := h.ServerWrite(1400)
	if err != nil {
		f.Fatal(err)
	}
	h.Wipe()
	c.k.Close()
	c.k = nil // Первый MixKey ответа заменяет ключ предыдущего шага.
	tx.Close()
	rx.Close()
	f.Add(hello)
	f.Add(resp)
	f.Add([]byte{22, 3, 3, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		var server HS
		server.Provider = true
		defer server.Wipe()
		_ = server.ServerRead(sk, bytes.Clone(b), nil)
		client := c
		defer client.Wipe()
		a, d, n, err := client.ClientFinish(bytes.Clone(b))
		defer a.Close()
		defer d.Close()
		if err == nil && (n <= 0 || n > len(b) || !ResponseComplete(b[:n])) {
			t.Fatal("неверная граница ответа")
		}
	})
}
