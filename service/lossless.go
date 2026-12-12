package service

import (
	"context"
	"net"
	"time"

	"github.com/splify2/xsteer/noise"
)

// Lossless соединяет один локальный UDP-поток с отдельной очередью
// QUIC DATAGRAM. Клиент закрепляет источник по первому пакету.
func Lossless(ctx context.Context, s *noise.Session, nc net.Conn, port int, server bool) error {
	dg, ok := nc.(noise.DatagramConn)
	if !ok || port < 1 || port > 65535 {
		return noise.ErrChannel
	}
	a := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	var sock *net.UDPConn
	var e error
	if server {
		sock, e = net.DialUDP("udp4", nil, a)
	} else {
		sock, e = net.ListenUDP("udp4", a)
	}
	if e != nil {
		return e
	}
	defer sock.Close()
	sock.SetReadBuffer(16 * 1024)
	keys, e := s.Datagrams()
	if e != nil {
		return e
	}
	defer keys.Close()
	ctx, cancel := context.WithDeadline(ctx, time.Unix(int64(s.Channel.Until), 0))
	defer cancel()
	var src *net.UDPAddr
	var buf [noise.DatagramMax + 1]byte
	if !server {
		sock.SetReadDeadline(time.Now().Add(20 * time.Second))
		n, from, e := sock.ReadFromUDP(buf[:])
		if e != nil {
			return e
		}
		src = from
		b, e := keys.Seal(buf[:n])
		if e != nil {
			return e
		}
		if e = dg.SendDatagram(b); e != nil {
			return e
		}
	}
	done := make(chan error, 1)
	go func() {
		for {
			sock.SetReadDeadline(time.Now().Add(30 * time.Second))
			n, from, e := sock.ReadFromUDP(buf[:])
			if e != nil {
				done <- e
				cancel()
				return
			}
			if !server && from.AddrPort() != src.AddrPort() {
				continue
			}
			if n == 0 || n > noise.DatagramMax {
				continue
			}
			b, e := keys.Seal(buf[:n])
			if e == nil {
				e = dg.SendDatagram(b)
			}
			if e != nil {
				done <- e
				cancel()
				return
			}
		}
	}()
	for {
		b, err := dg.ReceiveDatagram(ctx)
		if err != nil {
			e = err
			break
		}
		p, err := keys.Open(b)
		if err != nil {
			continue
		}
		if server {
			_, err = sock.Write(p)
		} else {
			_, err = sock.WriteToUDP(p, src)
		}
		if err != nil {
			e = err
			break
		}
	}
	sock.Close()
	nc.Close()
	<-done
	return e
}
