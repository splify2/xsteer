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
	usage := errors.New("ca nodes КЛЮЧ_CA ФАЙЛ СРОК [ИМЯ,]КЛЮЧ,IPv4:ПОРТ,tcp|quic|auto,ЗАГРУЗКА,КБИТ,МКС[,A,AAAA,ТУННЕЛЬ] ...")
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
		var node xlink.Node
		if len(p) == 7 || len(p) == 10 {
			node.Name = p[0]
			p = p[1:]
			if _, _, ok := provider.SplitName(node.Name); !ok {
				return usage
			}
			if len(p) == 9 {
				for i, dst := range []*netip.Addr{&node.IPv4, &node.IPv6, &node.Tunnel} {
					if p[i+6] != "" {
						a, e := netip.ParseAddr(p[i+6])
						if e != nil {
							return usage
						}
						*dst = a
					}
				}
				p = p[:6]
			}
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
		node.Key, node.Addr, node.Modes = key, addr, map[string]byte{"tcp": 1, "quic": 2, "auto": 3}[p[2]]
		node.Load, node.Rate, node.RTT = byte(load), uint32(rate), uint32(rtt)
		d.Nodes = append(d.Nodes, node)
	}
	seed, e := os.ReadFile(args[0])
	if e != nil {
		return e
	}
	defer clear(seed)
	if len(seed) < 32 {
		return usage
	}
	if domain := string(seed[32:]); domain != "" {
		for _, n := range d.Nodes {
			if _, zone, ok := provider.SplitName(n.Name); !ok || zone != domain {
				return usage
			}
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
