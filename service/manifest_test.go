package service

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

func TestManifest(t *testing.T) {
	for _, n := range []int{0, 1, 1 << 18, 1<<19 + 13, 32<<20 + 1} {
		data := bytes.Repeat([]byte{123}, n)
		m, e := digest(bytes.NewReader(data), int64(n))
		if e != nil || m.ID != sha256.Sum256(data) || len(m.Hashes) > 128 {
			t.Fatal(n, e)
		}
		b := m.encode()
		if _, e = ParseManifest(b); e != nil {
			t.Fatal(e)
		}
		if _, e = ParseManifest(b[:len(b)-1]); e == nil {
			t.Fatal("truncation")
		}
		b[len(b)-1] ^= 1
		if _, e = ParseManifest(b); e == nil {
			t.Fatal("merkle")
		}
	}
	if pieceSize(Limit) != 8<<20 {
		t.Fatal("size")
	}
}
