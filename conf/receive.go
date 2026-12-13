package conf

import "time"

// История относится к выбранному профилю. Измерение не переносится
// вместе с приглашением на другие устройства.
type ReceiveHistory struct {
	Kbps     uint32
	Measured int64
}

func (h ReceiveHistory) Rate(at time.Time) uint32 {
	age := at.Unix() - h.Measured
	if age < 0 || age >= 86400 || h.Kbps > 10_000_000 {
		return 0
	}
	return h.Kbps
}
func (h ReceiveHistory) Record(at time.Time, rate uint32) ReceiveHistory {
	rate = min(rate, 10_000_000)
	if prior := h.Rate(at); prior != 0 {
		rate = (prior + 3*rate) / 4
	}
	return ReceiveHistory{rate, at.Unix()}
}
func (c *Conf) ReceiveRate() uint32 {
	if c.ReceiveKbps != 0 {
		return c.ReceiveKbps
	}
	return c.History.Rate(time.Now())
}
