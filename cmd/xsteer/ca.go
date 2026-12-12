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
	usage := errors.New("ca init ФАЙЛ [ДОМЕН] | ca {intermediate|rotate|device|hub|admin} ФАЙЛ КЛЮЧ МАСКА СРОК [ИМЯ.xst] [ЦЕПОЧКА_HEX] | ca revoke КЛЮЧ | ca nodes КЛЮЧ_CA ФАЙЛ СРОК ЗАПИСЬ...")
	if (len(a) == 2 || len(a) == 3) && a[0] == "init" {
		var domain string
		if len(a) == 3 {
			domain = a[2]
			if !provider.Domain(domain) {
				return usage
			}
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
	domain, ok := keyDomain(seed)
	if !ok {
		return errors.New("нужен 32-байтовый ключ CA")
	}
	sk := ed25519.NewKeyFromSeed(seed[:32])
	defer clear(sk)
	now := uint64(time.Now().Unix())
	c := provider.Cert{Role: role, Key: key, Rights: uint16(rights), Start: now, End: now + uint64(ttl/time.Second)}
	var parent []byte
	for _, arg := range a[5:] {
		if strings.HasSuffix(arg, ".xst") && c.Name == "" {
			c.Name = arg
			continue
		}
		if parent != nil {
			return usage
		}
		parent, e = hex.DecodeString(arg)
		if e != nil || len(parent) == 0 {
			return provider.ErrCert
		}
	}
	if domain != "" && (role == provider.Hub || role == provider.Intermediate || role == provider.Cross) {
		if role != provider.Hub && c.Name == "" {
			c.Name = domain + ".xst"
		}
		if !strings.HasSuffix(c.Name, "."+domain+".xst") && !(role != provider.Hub && c.Name == domain+".xst") {
			return provider.ErrCert
		}
	}
	b, e := c.Issue(sk, parent)
	if e != nil {
		return e
	}
	fmt.Printf("%x\n", b)
	return nil
}

func keyDomain(seed []byte) (string, bool) {
	if len(seed) < 32 {
		return "", false
	}
	d := string(seed[32:])
	return d, d == "" || provider.Domain(d)
}
