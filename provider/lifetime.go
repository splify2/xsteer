package provider

import "time"

const (
	Day            = 24 * time.Hour
	IssuerTTL      = 90 * Day
	HubTTL         = 30 * Day
	DeviceTTL      = 7 * Day
	Overlap        = 7 * Day
	HubRenew       = 10 * Day
	DeviceRenew    = 2 * Day
	DirectoryTTL   = 30 * Day
	DirectoryRenew = 7 * Day
)

func RootEnd(start time.Time) uint64 { return uint64(start.UTC().AddDate(5, 0, 0).Unix()) }
func Lifetime(role byte) time.Duration {
	switch role {
	case Intermediate:
		return IssuerTTL
	case Hub:
		return HubTTL
	case Device, Admin:
		return DeviceTTL
	case Cross:
		return Overlap
	}
	return 0
}

// Transition проверяет отдельное разрешение старого CA на смену закрепления.
func (t Trust) Transition(raw []byte, domain string, now uint64) (Cert, error) {
	a, e := ParseChain(raw)
	if e != nil || len(a) != 1 {
		return Cert{}, ErrCert
	}
	c := a[0]
	if c.Role != Cross || c.Name != domain || c.Rights != 31 || c.Key == t.Root || t.Root == [32]byte{} || t.IsRevoked(t.Root) || t.IsRevoked(c.Key) || c.Start > now || now >= c.End || c.End-c.Start > uint64(Overlap/time.Second) || !c.signedBy(t.Root, raw) {
		return Cert{}, ErrCert
	}
	return c, nil
}
