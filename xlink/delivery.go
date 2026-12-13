package xlink

import "github.com/splify2/xsteer/noise"

// Delivery — наблюдение отправителя, кбит/с и промилле. Target равен нулю
// при BBR, даже если получатель запрашивал фиксированную скорость.
type Delivery struct {
	Requested, Target, Delivered, Loss uint32
	Mode                               string
}

const DeliverySize = 17

func (d Delivery) Append(b []byte) []byte {
	for _, v := range [...]uint32{d.Requested, d.Target, d.Delivered, d.Loss} {
		b = be.AppendUint32(b, v)
	}
	var mode byte
	switch d.Mode {
	case "bbr":
		mode = 1
	case "brutal":
		mode = 2
	}
	return append(b, mode)
}
func ReadDelivery(b []byte) (Delivery, bool) {
	if len(b) < DeliverySize || b[16] > 2 {
		return Delivery{}, false
	}
	d := Delivery{be.Uint32(b), be.Uint32(b[4:]), be.Uint32(b[8:]), be.Uint32(b[12:]), [...]string{"system", "bbr", "brutal"}[b[16]]}
	return d, d.Valid()
}

func (d Delivery) Valid() bool {
	return (d.Mode == "system" || d.Mode == "bbr" || d.Mode == "brutal") && d.Requested <= noise.MaxReceiveKbps && d.Target <= d.Requested && d.Loss <= 1000 && (d.Mode == "brutal") == (d.Target != 0)
}
