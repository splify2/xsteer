package link

import "testing"

type shortBatch struct{ Raw }

func (shortBatch) SendBatch([]Seglet) (int, error) { return 1, nil }
func TestPartialRecord(t *testing.T) {
	c := ready(1)
	c.raw = shortBatch{}
	c.seq = 200
	if e := c.SendRecord(make([]byte, 800), 510, 300, make([]byte, 320), nil); e == nil {
		t.Error("частичная отправка принята за полную")
	}
	if c.seq != 710 {
		t.Error("повторное использование смещения")
	}
}
