package main

import (
	"strings"
	"testing"
)

func TestJoinInput(t *testing.T) {
	for _, s := range []string{"", "\n\n", "xs2://2/abc\n", "xs2://2/abc\n" + strings.Repeat("x", 129) + "\n"} {
		if _, _, e := readJoin(strings.NewReader(s)); e == nil {
			t.Fatal("не отвергнут некорректный ввод")
		}
	}
	if link, pin, e := readJoin(strings.NewReader("xs2://2/abc\n 123 \n")); e != nil || link != "xs2://2/abc" || pin != " 123 " {
		t.Fatal("разбор stdin")
	}
}
