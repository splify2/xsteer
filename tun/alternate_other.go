//go:build !linux

package tun

import (
	"net/netip"
	"syscall"
)

// На Windows сокеты уже привязаны к физическому интерфейсу в DialControl.
func AlternateControl(_ string, _ netip.Addr) func(string, string, syscall.RawConn) error {
	return nil
}
