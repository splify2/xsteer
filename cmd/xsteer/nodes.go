package main

import (
	"crypto/ed25519"
	"errors"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
)

func signNodes(args []string) error {
	usage := errors.New("ca nodes КЛЮЧ_CA ФАЙЛ СРОК [ИМЯ,]КЛЮЧ,IPv4:ПОРТ,tcp|quic|auto,ЗАГРУЗКА,КБИТ,МКС[,IPv6,ТУННЕЛЬ] ...")
	if len(args) < 4 || len(args) > 3+xlink.MaxNodes {
		return usage
	}
	ttl, e := time.ParseDuration(args[2])
	if e != nil || ttl < time.Second {
		return usage
	}
	now := time.Now()
	d := xlink.Directory{Start: uint64(now.Unix()), End: uint64(now.Add(ttl).Unix())}
	for _, a := range args[3:] {
		p := strings.Split(a, ",")
		var n xlink.Node
		if len(p) == 7 || len(p) == 9 {
			n.Name, p = p[0], p[1:]
		}
		if len(p) == 8 {
			for i, ptr := range []*netip.Addr{&n.IPv6, &n.Tunnel} {
				if p[6+i] != "" {
					*ptr, e = netip.ParseAddr(p[6+i])
					if e != nil {
						return usage
					}
				}
			}
			p = p[:6]
		}
		if len(p) != 6 {
			return usage
		}
		key, e := conf.KeyDecode(p[0])
		if e != nil {
			return usage
		}
		addr, e := netip.ParseAddrPort(p[1])
		if e != nil {
			return usage
		}
		load, e := strconv.ParseUint(p[3], 10, 8)
		if e != nil {
			return usage
		}
		rate, e := strconv.ParseUint(p[4], 10, 32)
		if e != nil {
			return usage
		}
		rtt, e := strconv.ParseUint(p[5], 10, 32)
		if e != nil {
			return usage
		}
		d.Nodes = append(d.Nodes, xlink.Node{Name: n.Name, IPv6: n.IPv6, Tunnel: n.Tunnel, Key: key, Addr: addr, Modes: map[string]byte{"tcp": 1, "quic": 2, "auto": 3}[p[2]], Load: byte(load), Rate: uint32(rate), RTT: uint32(rtt)})
	}
	seed, e := os.ReadFile(args[0])
	if e != nil {
		return e
	}
	defer clear(seed)
	domain, ok := keyDomain(seed)
	if !ok {
		return usage
	}
	for _, n := range d.Nodes {
		if _, zone, valid := provider.SplitName(n.Name); domain != "" && (!valid || zone != domain) {
			return usage
		}
	}
	sk := ed25519.NewKeyFromSeed(seed[:32])
	defer clear(sk)
	b, e := d.Sign(sk)
	if e != nil {
		return e
	}
	return exclusive(args[1], b)
}
