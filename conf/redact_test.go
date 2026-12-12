package conf

import "testing"

func TestLogText(t *testing.T) {
	if LogText("ссылка %s адрес %s", "xs2://2/закрыто", "192.0.2.1:8443") != "ссылка [скрыто] адрес [скрыто]" {
		t.Fatal("не скрыты параметры")
	}
}
