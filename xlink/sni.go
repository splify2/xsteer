package xlink

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/splify2/xsteer/provider"
)

// Поле SNI в обоих клиентах ограничено 127 байтами.
const MaxSNI = 16

func ValidSNI(names []string) bool {
	if len(names) == 0 || len(names) > MaxSNI {
		return false
	}
	for i, s := range names {
		if len(s) > 127 || slices.Contains(names[:i], s) {
			return false
		}
		if ip, err := netip.ParseAddr(s); err == nil {
			if ip.Zone() != "" || ip.Is4In6() || ip.String() != s || ip.IsUnspecified() || ip.IsMulticast() {
				return false
			}
			continue
		}
		if !provider.Domain(s) || s == "xst" || strings.HasSuffix(s, ".xst") || strings.Trim(s, "0123456789.") == "" {
			return false
		}
	}
	return true
}

func (d Directory) validPolicy() bool {
	return ValidSNI(d.SNI) && d.CAHash != [32]byte{} && ValidPool(d.Pool)
}

// ValidPool проверяет весь диапазон, включая последнюю подсеть.
func ValidPool(p netip.Prefix) bool {
	if !p.IsValid() || !p.Addr().Is4() || !p.Addr().IsPrivate() || p != p.Masked() || p.Bits() > 29 {
		return false
	}
	switch p.Addr().As4()[0] {
	case 10:
		return p.Bits() >= 8
	case 172:
		return p.Bits() >= 12
	case 192:
		return p.Bits() >= 16
	}
	return false
}
