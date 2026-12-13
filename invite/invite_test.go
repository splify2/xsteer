package invite

import (
	"bytes"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func TestVector(t *testing.T) {
	var h [48]byte
	for i := range h {
		h[i] = byte(i)
	}
	b := make([]byte, 102)
	for i := range b {
		b[i] = byte(i + 1)
	}
	for _, pin := range []string{"", "74825916"} {
		s, e := seal(h, Bootstrap, b, pin)
		if e != nil {
			t.Fatal(e)
		}
		f := "testdata/v2" + pin + ".txt"
		v, e := os.ReadFile(f)
		if e != nil || s != strings.TrimSpace(string(v)) {
			t.Fatal("не совпал вектор")
		}
		k, p, e := Open(s, pin)
		if e != nil || k != Bootstrap || !bytes.Equal(b, p) {
			t.Fatal(e)
		}
		if _, _, e = Open(s, "неверный"); e == nil {
			t.Fatal("другой PIN")
		}
		if _, _, e = Open(s[:83]+"!"+s[84:], pin); e == nil {
			t.Fatal("подмена")
		}
	}
}
func TestTargets(t *testing.T) {
	var n int
	for _, a := range []string{"1.1.1.1:1", "192.168.123.123:65535"} {
		v := Target{Address: netip.MustParseAddrPort(a), Root: [32]byte{1}, Token: [32]byte{3}}
		s, e := v.Link(Bootstrap, "")
		if e != nil || strings.Contains(s, a) || n != 0 && len(s) != n {
			t.Fatal("выдача")
		}
		n = len(s)
		_, b, e := Open(s, "")
		w, err := ParseTarget(b)
		if e != nil || err != nil || w != v {
			t.Fatal("разбор")
		}
	}
}

func TestDeviceSize(t *testing.T) {
	for _, size := range []int{1, large - 3, large - 2, extended - 3, extended - 2, wide - 5, wide - 4} {
		body := bytes.Repeat([]byte{0xfe}, size)
		s, e := Seal(Device, body, "")
		if size > wide-5 {
			if e == nil {
				t.Fatal("слишком большой профиль принят")
			}
			continue
		}
		want := 2824
		if size > large-3 {
			want = 87475
		}
		if size > extended-3 {
			want = MaxLength
		}
		if e != nil || len(s) != want {
			t.Fatal("длина ссылки", e)
		}
		kind, b, e := Open(s, "")
		if e != nil || kind != Device || !bytes.Equal(b, body) {
			t.Fatal("перенос профиля", e)
		}
	}
}
