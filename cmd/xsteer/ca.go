package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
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
	usage := errors.New("ca init ФАЙЛ | ca {intermediate|rotate|device|hub|admin} ФАЙЛ КЛЮЧ МАСКА СРОК [ЦЕПОЧКА_HEX] | ca revoke КЛЮЧ")
	if len(a) == 2 && a[0] == "init" {
		pub, priv, e := ed25519.GenerateKey(nil)
		if e != nil {
			return e
		}
		defer clear(priv)
		if e = exclusive(a[1], priv.Seed()); e != nil {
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
	if len(a) != 5 && len(a) != 6 {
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
	if len(seed) != ed25519.SeedSize {
		return errors.New("нужен 32-байтовый ключ CA")
	}
	sk := ed25519.NewKeyFromSeed(seed)
	defer clear(sk)
	now := uint64(time.Now().Unix())
	c := provider.Cert{Role: role, Key: key, Rights: uint16(rights), Start: now, End: now + uint64(ttl/time.Second)}
	var parent []byte
	if len(a) == 6 {
		parent, e = hex.DecodeString(a[5])
		if e != nil || len(parent) < 128 || len(parent) > 256 || len(parent)%128 != 0 || [32]byte(parent[len(parent)-96:]) != [32]byte(sk[32:]) {
			return provider.ErrCert
		}
	}
	b, e := c.Sign(sk)
	if e != nil {
		return e
	}
	fmt.Printf("%x\n", append(parent, b...))
	return nil
}
