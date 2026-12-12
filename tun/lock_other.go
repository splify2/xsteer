//go:build (!windows && !linux) || android

package tun

import (
	"errors"
	"net/netip"
	"syscall"
)

var errLock = errors.New("на этой платформе Kill Switch должен обеспечивать владелец VPN-интерфейса")

func LockNetwork(string, netip.AddrPort) (func() error, error) { return nil, errLock }
func MarkTunnel(syscall.RawConn) error                         { return errLock }
func LockDNS(string, []string) error                           { return errLock }
