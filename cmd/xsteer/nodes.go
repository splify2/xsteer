package main

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
)

func signNodes(args []string) error {
	usage := errors.New("ca nodes КЛЮЧ_CA ФАЙЛ СРОК [ИМЯ.xst,]КЛЮЧ,IPv4:ПОРТ,tcp|quic|auto,ЗАГРУЗКА,КБИТ,МКС[,IPv4,IPv6,ТУННЕЛЬ] ...")
	if len(args) >= 3 && strings.Contains(args[2], ",") {
		args = append([]string{args[0], args[1], provider.DirectoryTTL.String()}, args[2:]...)
	}
	if len(args) < 4 || len(args) > 3+xlink.MaxNodes {
		return usage
	}
	ttl, e := time.ParseDuration(args[2])
	if e != nil || ttl < time.Second {
		return usage
	}
	sk, domain, end, e := readCA(args[0])
	if e != nil {
		return e
	}
	defer clear(sk)
	now := time.Now()
	d := xlink.Directory{Start: uint64(now.Unix()), End: uint64(now.Add(ttl).Unix())}
	if d.End > end {
		return provider.ErrCert
	}
	for _, a := range args[3:] {
		p := strings.Split(a, ",")
		var node xlink.Node
		if len(p) >= 7 {
			node.Name = p[0]
			p = p[1:]
			if _, d, ok := provider.SplitName(node.Name); !ok || domain != "" && d != domain {
				return usage
			}
			if len(p) == 9 {
				for i, raw := range p[6:] {
					if raw == "-" {
						continue
					}
					ip, err := netip.ParseAddr(raw)
					if err != nil || ip.Zone() != "" || ip.Is4() != (i != 1) || ip.IsMulticast() || ip.IsUnspecified() {
						return usage
					}
					switch i {
					case 0:
						node.IPv4 = ip.As4()
					case 1:
						node.IPv6 = ip.As16()
					case 2:
						node.Tunnel = ip.As4()
					}
				}
				p = p[:6]
			}
		} else if domain != "" {
			return usage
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
	b, e := d.Sign(sk)
	if e != nil {
		return e
	}
	return exclusive(args[1], b)
}
