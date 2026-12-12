package xlink

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/splify2/xsteer/provider"
)

// Поле SNI в обоих клиентах ограничено 127 байтами.
const MaxSNI = 16

// DefaultSNI воспроизводится старым клиентом с одним IP по закреплённому
// корню. Это позволяет получить первый новый каталог без запроса к DNS.
func DefaultSNI(root [32]byte) string {
	sum := sha256.Sum256(root[:])
	return fmt.Sprintf("edge-%x.net", sum[:6])
}

func ValidSNI(names []string) bool { return validNames(names, false) }

func validNames(names []string, legacy bool) bool {
	if len(names) == 0 || len(names) > MaxSNI {
		return false
	}
	for i, s := range names {
		if len(s) > 127 || slices.Contains(names[:i], s) {
			return false
		}
		if ip, err := netip.ParseAddr(s); err == nil {
			if !legacy || ip.Zone() != "" || ip.Is4In6() || ip.String() != s || ip.IsUnspecified() || ip.IsMulticast() {
				return false
			}
			continue
		}
		if !legacy && !strings.Contains(s, ".") || !provider.Domain(s) || s == "xst" || strings.HasSuffix(s, ".xst") || strings.Trim(s, "0123456789.") == "" {
			return false
		}
	}
	return true
}

func (d Directory) WorkingNames(root [32]byte) []string {
	var names []string
	for _, s := range d.SNI {
		if ValidSNI([]string{s}) {
			names = append(names, s)
		}
	}
	if len(names) == 0 && len(d.SNI) > 0 {
		names = []string{DefaultSNI(root)}
	}
	return names
}

func (d Directory) validPolicy(legacy bool) bool {
	return validNames(d.SNI, legacy) && d.CAHash != [32]byte{} && ValidPool(d.Pool)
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
