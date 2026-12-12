package noise

import (
	"bytes"
	"github.com/splify2/xsteer/provider"
	"testing"
)

func TestDatagramWindow(t *testing.T) {
	a := &Keys{root: [32]byte{42}, kind: AEADChaCha}
	s := Session{Tx: a, Rx: a, Channel: Channel{Mask: provider.Lossless, Until: ^uint64(0)}}
	d, e := s.Datagrams()
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close()
	var p [][]byte
	for i := 0; i < 70; i++ {
		b, e := d.Seal([]byte{byte(i)})
		if e != nil {
			t.Fatal(e)
		}
		p = append(p, b)
	}
	bad := bytes.Clone(p[66])
	bad[0] = 255
	if _, e = d.Open(bad); e == nil {
		t.Fatal("принята подмена")
	}
	for _, i := range []int{66, 65, 68, 67, 69, 6} {
		v, e := d.Open(bytes.Clone(p[i]))
		if e != nil || len(v) != 1 || int(v[0]) != i {
			t.Fatalf("не принят %d", i)
		}
		if _, e = d.Open(p[i]); e == nil {
			t.Fatal("повтор")
		}
	}
	if _, e = d.Open(p[5]); e == nil {
		t.Fatal("слишком старый номер")
	}
}
