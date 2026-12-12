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

// Domain принимает часть между первой меткой и служебным суффиксом.
func Domain(s string) bool {
	if len(s) > 247 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if !Label(l) {
			return false
		}
	}
	return true
}

func SplitName(s string) (label, domain string, ok bool) {
	stem, ok := strings.CutSuffix(s, ".xst")
	if !ok || len(s) > 253 {
		return "", "", false
	}
	label, domain, ok = strings.Cut(stem, ".")
	return label, domain, ok && Label(label) && Domain(domain)
}

func (c Cert) validName() bool {
	if c.Name == "" {
		return true
	}
	if c.Role == Intermediate || c.Role == Cross {
		return Domain(c.Name)
	}
	_, _, ok := SplitName(c.Name)
	return c.Role == Hub && ok
}
func (c Cert) within(p Cert) bool {
	if p.Name == "" || c.Role == Device || c.Role == Admin {
		return true
	}
	d := c.Name
	if c.Role == Hub {
		_, d, _ = SplitName(c.Name)
	}
	return d == p.Name || strings.HasSuffix(d, "."+p.Name)
}
