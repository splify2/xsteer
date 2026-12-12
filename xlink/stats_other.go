//go:build !linux

package xlink

import "net"

func tcpStats(net.Conn) Counters { return Counters{} }
