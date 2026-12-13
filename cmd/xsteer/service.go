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
	"strconv"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/service"
	"github.com/splify2/xsteer/transport"
	"github.com/splify2/xsteer/xlink"
)

func cmdService(a []string) error {
	usage := errors.New("approve КАТАЛОГ КЛЮЧ ЦЕПОЧКА_HEX АДРЕС/ПРЕФИКС | enroll ПРОФИЛЬ НОВЫЙ_ФАЙЛ | revocations ПРОФИЛЬ НОВЫЙ_ФАЙЛ | publish КАТАЛОГ ФАЙЛ | fetch ПРОФИЛЬ SHA256 НОВЫЙ_ФАЙЛ")
	if a[0] == "probe" && len(a) == 2 {
		cfg, sec, _, e := conf.LoadAny(a[1], conf.RoleSpoke)
		if e != nil {
			return e
		}
		defer sec.Wipe()
		if !cfg.Provider || !noise.SupportsPath(cfg.Trust) {
			return provider.ErrCert
		}
		p := cfg.Peers[0]
		addr, e := netip.ParseAddrPort(net.JoinHostPort(p.Endpoint, strconv.Itoa(p.EndpointPort)))
		if e != nil {
			return e
		}
		store, e := cfg.OpenTrust()
		if e != nil {
			return e
		}
		trust, _ := store.Snapshot()
		carrier, e := transport.NewClientWithCA(cfg.TLSName, cfg.TLSCAFile, cfg.TLSCA)
		if e != nil {
			return e
		}
		dial := xlink.Dialer{Carrier: carrier, Priv: sec.Priv, Exit: p.Pub, Trust: trust, SNI: cfg.SNI, Brutal: cfg.BrutalBPS}
		ok := false
		for i, name := range []string{"tcp", "quic"} {
			if cfg.Transport != "" && cfg.Transport != "auto" && cfg.Transport != name {
				continue
			}
			q, _, err := dial.Probe(context.Background(), xlink.Path{Key: p.Pub, Addr: addr, Transport: byte(i + 1)}, false, xlink.Report{Capacity: xlink.Capacity{Limit: cfg.LinkKbps}})
			if err == nil {
				fmt.Printf("%s %.2f Мбит/с, RTT %.2f мс\n", name, float64(q.Rate)/1000, float64(q.RTT)/1000)
				ok = true
			}
		}
		if !ok {
			return errors.New("нет ответа на пробу xlink, проверьте доступность и право xlink")
		}
		return nil
	}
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
	if a[0] == "lossless" && len(a) == 3 {
		n, e := strconv.ParseUint(a[2], 10, 16)
		if e != nil || n == 0 {
			return usage
		}
		cfg, sec, _, e := conf.LoadAny(a[1], conf.RoleSpoke)
		if e != nil {
			return e
		}
		defer sec.Wipe()
		if !cfg.Provider || cfg.Transport == "tcp" {
			return noise.ErrChannel
		}
		cfg.Transport = "quic"
		nc, s, e := serviceConnect(cfg, sec, noise.Channel{Mask: provider.Lossless})
		if e != nil {
			return e
		}
		defer nc.Close()
		defer s.Close()
		return service.Lossless(context.Background(), s, nc, int(n), false)
	}
	if a[0] == "dns" && len(a) == 3 {
		return dnsProxy(a[1], a[2])
	}
	if !((a[0] == "enroll" || a[0] == "revocations") && len(a) == 3 || a[0] == "fetch" && len(a) == 4) {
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
	if a[0] == "revocations" {
		if len(cfg.Trust.Chain) == 0 {
			return provider.ErrCert
		}
		ch.Mode = 0
	}
	var id [32]byte
	if a[0] == "fetch" {
		b, e := hex.DecodeString(a[2])
		if e != nil || len(b) != 32 {
			return usage
		}
		copy(id[:], b)
		receiveHistory(cfg)
		ch = noise.Channel{Mask: provider.Down, Mode: 2, ReceiveKbps: cfg.ReceiveRate()}
		rand.Read(sec.Priv[:])
	}
	key, e := ecdh.X25519().NewPrivateKey(sec.Priv[:])
	if e != nil {
		return e
	}
	pub := [32]byte(key.PublicKey().Bytes())
	if ch.Mode == 1 {
		fmt.Printf("Отпечаток заявки %x\n", pub[:6])
	}
	nc, s, e := serviceConnect(cfg, sec, ch)
	if e != nil {
		return e
	}
	defer nc.Close()
	defer s.Close()
	nc.SetDeadline(time.Now().Add(2 * time.Minute))
	if ch.Mode == 2 {
		return service.Download(s, id, a[3])
	}
	if ch.Mode == 0 {
		cfg.Trust.Revoked, e = service.Revocations(s, cfg.Trust)
		if e != nil {
			return e
		}
		out, err := conf.Render(cfg, sec)
		if err != nil {
			return err
		}
		return exclusive(a[2], []byte(out))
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

func serviceConnect(cfg *conf.Conf, sec *conf.Secrets, ch noise.Channel) (net.Conn, *noise.Session, error) {
	if err := cfg.ValidateTLS(conf.RoleSpoke); err != nil {
		return nil, nil, err
	}
	store, err := cfg.OpenTrust()
	if err != nil {
		return nil, nil, err
	}
	trust, _ := store.Snapshot()
	carrier, e := transport.NewClientWithCA(cfg.TLSName, cfg.TLSCAFile, cfg.TLSCA)
	if e != nil {
		return nil, nil, e
	}
	hub := cfg.Peers[0]
	addr := net.JoinHostPort(hub.Endpoint, fmt.Sprint(hub.EndpointPort))
	var nc net.Conn
	if cfg.Transport != "tcp" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		nc, e = carrier.DialQUIC(ctx, addr, nil, cfg.BrutalBPS)
		cancel()
	}
	if nc == nil && cfg.Transport != "quic" {
		nc, e = carrier.DialTCP(context.Background(), &net.Dialer{Timeout: 5 * time.Second}, addr)
	}
	if e != nil {
		return nil, nil, e
	}

	s, e := noise.Connect(nc, sec.Priv, hub.Pub, cfg.SNI, trust, ch)
	if e != nil {
		nc.Close()
		return nil, nil, e
	}
	return nc, s, nil
}

// dnsProxy слушает только петлю. Ошибка канала никогда не переводит
// запрос на системный резолвер.
func dnsProxy(path, port string) error {
	n, e := strconv.ParseUint(port, 10, 16)
	if e != nil || n == 0 {
		return errors.New("нужен порт DNS")
	}
	cfg, sec, _, e := conf.LoadAny(path, conf.RoleSpoke)
	if e != nil {
		return e
	}
	defer sec.Wipe()
	if !cfg.Provider || len(cfg.Trust.Chain) == 0 {
		return provider.ErrCert
	}
	sock, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(n)})
	if e != nil {
		return e
	}
	defer sock.Close()
	var nc net.Conn
	var s *noise.Session
	stop := func() {
		if s != nil {
			nc.Close()
			s.Close()
			s = nil
		}
	}
	defer stop()
	var buf [4097]byte
	cache := service.Cache{}
	for {
		size, from, e := sock.ReadFromUDP(buf[:])
		if e != nil {
			return e
		}
		q := buf[:size]
		if service.Question(q) == 0 {
			continue
		}
		if r := cache.Lookup(q, time.Now()); r != nil && s != nil && s.Channel.Valid() {
			sock.WriteToUDP(r, from)
			continue
		}
		for attempt := 0; attempt < 2; attempt++ {
			if s == nil {
				// После обновления профиля работающим xtun применяем только
				// более новый подписанный каталог той же сети и устройства.
				if len(cfg.SignedNodes) > 0 && path != "-" && !conf.IsLink(path) {
					if disk, key, err := conf.Load(path, conf.RoleSpoke); err == nil {
						if key.Priv == sec.Priv {
							if updated, _, err := cfg.WithDirectory(disk.SignedNodes, cfg.Trust); err == nil {
								cfg = updated
							}
						}
						key.Wipe()
					}
				}
				nc, s, e = serviceConnect(cfg, sec, noise.Channel{Mask: provider.DNS})
				if e != nil {
					break
				}
			}
			nc.SetDeadline(time.Now().Add(3 * time.Second))
			r, err := service.Query(s, q)
			if err != nil {
				stop()
				continue
			}
			cache.Remember(q, r, time.Now())
			sock.WriteToUDP(r, from)
			break
		}
	}
}
