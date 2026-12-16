package provider

import "strings"

func Label(s string) bool {
	if len(s) == 0 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// Domain принимает часть между первой меткой и зоной xst.
func Domain(s string) bool {
	if len(s) > 247 {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if !Label(label) {
			return false
		}
	}
	return true
}
func SplitName(name string) (string, string, bool) {
	label, zone, ok := strings.Cut(name, ".")
	domain, tail := strings.CutSuffix(zone, ".xst")
	return label, domain, ok && tail && len(name) <= 253 && Label(label) && Domain(domain)
}
func (c Cert) validName() bool {
	if c.Name == "" {
		return true
	}
	switch c.Role {
	case Hub:
		_, _, ok := SplitName(c.Name)
		return ok
	case Intermediate, Cross:
		domain, ok := strings.CutSuffix(c.Name, ".xst")
		return ok && Domain(domain)
	}
	return false
}
func (c Cert) permits(child Cert) bool {
	if c.Name == "" || child.Role == Device || child.Role == Admin {
		return true
	}
	return child.Role != Hub && child.Name == c.Name || strings.HasSuffix(child.Name, "."+c.Name)
}

// CheckHub связывает лист с записью проверенного каталога.
// Старый профиль принимает только безымянный лист.
func (t Trust) CheckHub(c Cert, now uint64) error {
	if t.Names == nil && c.Name == "" {
		return nil
	}
	if c.Name == "" || t.Names[c.Key] != c.Name || now >= t.NamesUntil {
		return ErrCert
	}
	return nil
}
