package service

import "testing"

func TestMergeRevoked(t *testing.T) {
	a, b := [32]byte{1}, [32]byte{2}
	local := [][32]byte{a}
	out, e := mergeRevoked(local, append(a[:], b[:]...))
	if e != nil || len(out) != 2 || out[0] != a || out[1] != b {
		t.Fatal(out, e)
	}
	out[0] = b
	if local[0] != a {
		t.Fatal("список изменился до применения")
	}
	for _, bad := range [][]byte{make([]byte, 1), make([]byte, 33), make([]byte, 65*32)} {
		if _, e := mergeRevoked(local, bad); e == nil {
			t.Fatal(len(bad))
		}
	}
	if _, e := mergeRevoked(make([][32]byte, 64), a[:]); e == nil {
		t.Fatal("потерян прежний запрет")
	}
}
