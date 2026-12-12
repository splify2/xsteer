package desktop

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// SOCKS5 CONNECT для приложений с явной настройкой прокси.
// WFP ограничивает доступ к порту выбранными исполняемыми файлами.
const ProxyPort = 10808

type proxyDial func(context.Context, string) (net.Conn, error)

func serveApp(ctx context.Context, c net.Conn, dial proxyDial) {
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	var buf [260]byte
	read := func(n int) bool { _, e := io.ReadFull(c, buf[:n]); return e == nil }
	if !read(2) || buf[0] != 5 || buf[1] == 0 {
		return
	}
	n := int(buf[1])
	if !read(n) {
		return
	}
	ok := false
	for _, m := range buf[:n] {
		if m == 0 {
			ok = true
		}
	}
	if !ok {
		c.Write([]byte{5, 255})
		return
	}
	if _, e := c.Write([]byte{5, 0}); e != nil {
		return
	}
	if !read(4) || buf[0] != 5 || buf[1] != 1 || buf[2] != 0 {
		return
	}
	var host string
	switch buf[3] {
	case 1:
		if !read(4) {
			return
		}
		host = netip.AddrFrom4([4]byte(buf[:4])).String()
	case 3:
		if !read(1) || buf[0] == 0 {
			return
		}
		n = int(buf[0])
		if !read(n) {
			return
		}
		host = string(buf[:n])
		if strings.ContainsAny(host, ":/\\\x00\r\n") {
			return
		}
	default:
		return
	}
	if !read(2) {
		return
	}
	port := binary.BigEndian.Uint16(buf[:2])
	if port == 0 {
		return
	}
	remote, e := dial(ctx, net.JoinHostPort(host, fmt.Sprint(port)))
	reply := []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	if e != nil {
		reply[1] = 5
		c.Write(reply)
		return
	}
	defer remote.Close()
	stopRemote := context.AfterFunc(ctx, func() { remote.Close() })
	defer stopRemote()
	if _, e = c.Write(reply); e != nil {
		return
	}
	c.SetDeadline(time.Time{})
	done := make(chan struct{})
	go func() {
		io.Copy(remote, c)
		if tcp, ok := remote.(*net.TCPConn); ok {
			tcp.CloseWrite()
		}
		close(done)
	}()
	io.Copy(c, remote)
	c.Close()
	remote.Close()
	<-done
}

func startProxy(parent context.Context, address string, ctl Control) (func(), error) {
	ln, e := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", ProxyPort))
	if e != nil {
		return nil, e
	}
	ctx, cancel := context.WithCancel(parent)
	dial := func(ctx context.Context, target string) (net.Conn, error) {
		host, port, e := net.SplitHostPort(target)
		if e != nil {
			return nil, e
		}
		ctx, stop := context.WithTimeout(ctx, 10*time.Second)
		defer stop()
		ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
		if e != nil {
			return nil, e
		}
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(address)}, Control: ctl}
		for _, ip := range ips {
			ip = ip.Unmap()
			if !ip.Is4() || !ip.IsGlobalUnicast() || ip.String() == address {
				continue
			}
			conn, e := d.DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), port))
			if e == nil {
				return conn, nil
			}
		}
		return nil, errors.New("нет соединения через Wintun")
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		slots := make(chan struct{}, 64)
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			select {
			case slots <- struct{}{}:
			default:
				c.Close()
				continue
			}
			wg.Go(func() { defer func() { <-slots }(); serveApp(ctx, c, dial) })
		}
	})
	return func() { cancel(); ln.Close(); wg.Wait() }, nil
}
