//go:build !linux

package transport

import "net"

func tcpDownlink(net.Conn, uint32) string { return "system" }
func tuneTCP(net.Conn) func()             { return nil }
