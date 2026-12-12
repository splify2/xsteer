package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/service"
	"github.com/splify2/xsteer/transport"
)

func cmdService(a []string) error {
	usage := errors.New("approve КАТАЛОГ КЛЮЧ ЦЕПОЧКА_HEX АДРЕС/ПРЕФИКС | enroll ПРОФИЛЬ НОВЫЙ_ФАЙЛ | publish КАТАЛОГ ФАЙЛ | fetch ПРОФИЛЬ SHA256 НОВЫЙ_ФАЙЛ")
	if a[0] == "approve" && len(a) == 5 {
		key, e := conf.KeyDecode(a[2])
		if e != nil {
			return e
		}
		chain, e := hex.DecodeString(a[3])
		if e != nil {
			return e
		}
		return service.Approve(a[1], key, chain, a[4])
	}
	if a[0] == "publish" && len(a) == 3 {
		id, e := service.Publish(a[1], a[2])
		if e == nil {
			fmt.Printf("%x\n", id)
		}
		return e
	}
	if !(a[0] == "enroll" && len(a) == 3 || a[0] == "fetch" && len(a) == 4) {
		return usage
	}
	cfg, sec, _, e := conf.LoadAny(a[1], conf.RoleSpoke)
	if e != nil {
		return e
	}
	defer sec.Wipe()
	if !cfg.Provider {
		return errors.New("требуется ProviderRoot")
	}
	ch := noise.Channel{Mask: provider.Link, Mode: 1}
	var id [32]byte
	if a[0] == "fetch" {
		b, e := hex.DecodeString(a[2])
		if e != nil || len(b) != 32 {
			return usage
		}
		copy(id[:], b)
		ch = noise.Channel{Mask: provider.Down, Mode: 2}
		rand.Read(sec.Priv[:])
	}
	key, e := ecdh.X25519().NewPrivateKey(sec.Priv[:])
	if e != nil {
		return e
	}
	pub := [32]byte(key.PublicKey().Bytes())
	if ch.Mode == 1 {
		fmt.Println("Ключ заявки", conf.KeyEncode(pub))
	}
	hub := cfg.Peers[0]
	addr := net.JoinHostPort(hub.Endpoint, fmt.Sprint(hub.EndpointPort))
	var nc net.Conn
	if cfg.Transport != "tcp" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		nc, e = transport.Dial(ctx, addr, nil, cfg.BrutalBPS)
		cancel()
	}
	if nc == nil && cfg.Transport != "quic" {
		nc, e = net.DialTimeout("tcp", addr, 5*time.Second)
	}
	if e != nil {
		return e
	}
	defer nc.Close()
	s, e := noise.Connect(nc, sec.Priv, hub.Pub, cfg.SNI, cfg.Trust, ch)
	if e != nil {
		return e
	}
	defer s.Close()
	nc.SetDeadline(time.Now().Add(2 * time.Minute))
	if ch.Mode == 2 {
		return service.Download(s, id, a[3])
	}
	chain, setting, e := service.Enroll(s, cfg.Trust, pub, uint64(time.Now().Unix()))
	if e != nil {
		return e
	}
	prefix, e := netip.ParsePrefix(setting)
	if e != nil {
		return e
	}
	ip := prefix.Addr().As4()
	cfg.Addr = binary.BigEndian.Uint32(ip[:])
	cfg.AddrPlen = prefix.Bits()
	cfg.Trust.Chain = chain
	out, e := conf.Render(cfg, sec)
	if e != nil {
		return e
	}
	return exclusive(a[2], []byte(out))
}
