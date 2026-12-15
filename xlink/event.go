package xlink

import (
	"fmt"
	"net/netip"

	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/wire"
)

// FlagSwitch объявляет только сервер, в ответе IK. В предложении
// клиента этот бит занят номером соединения.
const FlagSwitch byte = noise.FlagSwitch
const SwitchSize = 64

type Route struct {
	Entry, Exit netip.AddrPort
	Transport   byte
	Sample
}

func (r Route) String() string {
	via := ""
	if r.Exit != r.Entry {
		via = " через " + r.Entry.String()
	}
	return fmt.Sprintf("%s%s/%s (RTT %.1f мс, потери %d ‰, %d кбит/с)", r.Exit, via, r.Protocol(), float64(r.RTT)/1000, r.Loss, r.Rate)
}
func (r Route) Protocol() string {
	if r.Transport == 2 {
		return "QUIC"
	}
	return "TCP"
}

type Switch struct {
	At         int64 // время фиксации, Unix в миллисекундах
	Connection int
	Reason     Reason
	From, To   Route
}

func (s Switch) String() string {
	return fmt.Sprintf("xlink %d — %s, %s → %s", s.Connection, s.Reason.Text(), s.From, s.To)
}

var reasons = [...]Reason{"", Loss, Delay, Down, Removed, Manual}

func (s Switch) Append(b []byte) []byte {
	b = append(b, "XSW1"...)
	b = be.AppendUint64(b, uint64(s.At))
	var code byte
	for i, r := range reasons {
		if r == s.Reason {
			code = byte(i)
		}
	}
	b = append(b, byte(s.Connection), code)
	for _, r := range [...]Route{s.From, s.To} {
		for _, a := range [...]netip.AddrPort{r.Entry, r.Exit} {
			ip := a.Addr().As4()
			b = append(b, ip[:]...)
			b = be.AppendUint16(b, a.Port())
		}
		b = append(b, r.Transport)
		b = be.AppendUint32(b, r.Rate)
		b = be.AppendUint32(b, r.RTT)
		b = be.AppendUint32(b, r.Loss)
	}
	return b
}

func ReadSwitch(b []byte) (*Switch, bool) {
	if len(b) != SwitchSize || string(b[:4]) != "XSW1" || int(b[13]) >= len(reasons) {
		return nil, false
	}
	s := &Switch{At: int64(be.Uint64(b[4:])), Connection: int(b[12]), Reason: reasons[b[13]]}
	b = b[14:]
	for _, r := range []*Route{&s.From, &s.To} {
		for _, a := range []*netip.AddrPort{&r.Entry, &r.Exit} {
			*a = netip.AddrPortFrom(netip.AddrFrom4([4]byte(b)), be.Uint16(b[4:]))
			b = b[6:]
		}
		r.Transport = b[0]
		r.Sample = Sample{Rate: be.Uint32(b[1:]), RTT: be.Uint32(b[5:]), Loss: be.Uint32(b[9:])}
		b = b[13:]
	}
	return s, s.Valid()
}

func (s Switch) Valid() bool {
	if s.At <= 0 || s.Reason.Text() == "" || s.Connection < 0 || s.Connection >= wire.ConnsMax {
		return false
	}
	for _, r := range [...]Route{s.From, s.To} {
		if r.Transport < 1 || r.Transport > 2 || r.Loss > 1000 {
			return false
		}
		for _, a := range [...]netip.AddrPort{r.Entry, r.Exit} {
			if !a.Addr().Is4() || a.Addr().IsMulticast() || a.Addr().IsUnspecified() || a.Port() == 0 {
				return false
			}
		}
	}
	return s.From.Entry != s.To.Entry || s.From.Exit != s.To.Exit || s.From.Transport != s.To.Transport
}
