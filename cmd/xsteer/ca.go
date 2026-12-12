package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/provider"
)

func exclusive(path string, data []byte) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(data)
	return errors.Join(e, f.Close())
}

func cmdCA(a []string) error {
	if len(a) > 0 && a[0] == "nodes" {
		return signNodes(a[1:])
	}
	usage := errors.New("ca init ФАЙЛ [ДОМЕН] | ca {intermediate|rotate|device|hub|admin} ФАЙЛ КЛЮЧ МАСКА СРОК [ИМЯ] [ЦЕПОЧКА_HEX] | ca revoke КЛЮЧ | ca nodes КЛЮЧ_CA ФАЙЛ СРОК ЗАПИСЬ...")
	if (len(a) == 2 || len(a) == 3) && a[0] == "init" {
		domain := os.Getenv("XNODE_DOMAIN")
		if len(a) == 3 {
			domain = a[2]
			if domain == "" {
				return usage
			}
		}
		if domain != "" && !provider.Domain(domain) {
			return usage
		}
		pub, priv, e := ed25519.GenerateKey(nil)
		if e != nil {
			return e
		}
		defer clear(priv)
		if e = exclusive(a[1], append(priv.Seed(), domain...)); e != nil {
			return e
		}
		fmt.Println(conf.KeyEncode([32]byte(pub)))
		return nil
	}
	if len(a) == 2 && a[0] == "revoke" {
		k, e := conf.KeyDecode(a[1])
		if e != nil {
			return e
		}
		fmt.Println("Revoked = " + conf.KeyEncode(k))
		return nil
	}
	if len(a) < 5 || len(a) > 7 {
		return usage
	}
	role := map[string]byte{"intermediate": provider.Intermediate, "rotate": provider.Cross, "device": provider.Device, "hub": provider.Hub, "admin": provider.Admin}[a[0]]
	key, e := conf.KeyDecode(a[2])
	if e != nil {
		return e
	}
	rights, e := strconv.ParseUint(a[3], 0, 16)
	if e != nil {
		return usage
	}
	ttl, e := time.ParseDuration(a[4])
	if e != nil || ttl < time.Second || role == 0 {
		return usage
	}
	seed, e := os.ReadFile(a[1])
	if e != nil {
		return e
	}
	defer clear(seed)
	if len(seed) < 32 {
		return usage
	}
	domain := string(seed[32:])
	if domain != "" && !provider.Domain(domain) {
		return usage
	}
	sk := ed25519.NewKeyFromSeed(seed[:32])
	defer clear(sk)
	now := uint64(time.Now().Unix())
	c := provider.Cert{Role: role, Key: key, Rights: uint16(rights), Start: now, End: now + uint64(ttl/time.Second)}
	var parent []byte
	for _, v := range a[5:] {
		if strings.Contains(v, ".") {
			if c.Name != "" {
				return usage
			}
			c.Name = v
			continue
		}
		if len(parent) > 0 {
			return usage
		}
		parent, e = hex.DecodeString(v)
		if e != nil || len(parent) == 0 {
			return provider.ErrCert
		}
	}
	if domain != "" {
		zone := domain + ".xst"
		switch role {
		case provider.Hub:
			_, d, ok := provider.SplitName(c.Name)
			if !ok || d != domain && !strings.HasSuffix(d, "."+domain) {
				return provider.ErrCert
			}
		case provider.Intermediate, provider.Cross:
			if c.Name == "" {
				c.Name = zone
			}
			if c.Name != zone && !strings.HasSuffix(c.Name, "."+zone) {
				return provider.ErrCert
			}
		}
	}
	b, e := c.Issue(sk, parent)
	if e != nil {
		return e
	}
	fmt.Printf("%x\n", b)
	return nil
}
