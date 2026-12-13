package desktop

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const AutoReceive = "Автоматически"

func ReceiveText(kbps uint32) string {
	if kbps == 0 {
		return AutoReceive
	}
	return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%d,%03d", kbps/1000, kbps%1000), "0"), ",")
}
func parseReceive(text string) (uint32, error) {
	v := strings.TrimSpace(text)
	if strings.EqualFold(v, AutoReceive) {
		return 0, nil
	}
	whole, frac, dot := strings.Cut(strings.ReplaceAll(v, ",", "."), ".")
	if whole != "" && (!dot || len(frac) > 0) && len(frac) <= 3 && strings.Trim(whole+frac, "0123456789") == "" {
		n, e := strconv.ParseUint(whole+frac+strings.Repeat("0", 3-len(frac)), 10, 32)
		if e == nil && n > 0 && n <= 10_000_000 {
			return uint32(n), nil
		}
	}
	return 0, errors.New("выберите «Автоматически» или укажите скорость от 0,001 до 10 000 Мбит/с")
}
func (p Profile) SetReceive(text string) (Profile, error) {
	kbps, e := parseReceive(text)
	if e != nil {
		return p, e
	}
	c, s, e := p.Open()
	if e != nil {
		return p, e
	}
	defer s.Wipe()
	c.ReceiveKbps = kbps
	return p.save(c, s)
}
