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
	"github.com/splify2/xsteer/xlink"
)

func signNodes(args []string) error {
	usage := errors.New("ca nodes КЛЮЧ_CA ФАЙЛ СРОК КЛЮЧ,IPv4:ПОРТ,tcp|quic|auto,ЗАГРУЗКА,КБИТ,МКС ...")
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
		d.Nodes = append(d.Nodes, xlink.Node{Key: key, Addr: addr, Modes: map[string]byte{"tcp": 1, "quic": 2, "auto": 3}[p[2]], Load: byte(load), Rate: uint32(rate), RTT: uint32(rtt)})
	}
	seed, e := os.ReadFile(args[0])
	if e != nil {
		return e
	}
	defer clear(seed)
	if len(seed) != 32 {
		return usage
	}
	sk := ed25519.NewKeyFromSeed(seed)
	defer clear(sk)
	b, e := d.Sign(sk)
	if e != nil {
		return e
	}
	return exclusive(args[1], b)
}
