package main

import (
	"crypto/ed25519"
	"encoding/binary"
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

func readCA(path string) (ed25519.PrivateKey, string, uint64, error) {
	b, e := os.ReadFile(path)
	if e != nil {
		return nil, "", 0, e
	}
	defer clear(b)
	domain := ""
	end := ^uint64(0)
	if len(b) >= 44 && string(b[:4]) == "XSK4" {
		end = binary.BigEndian.Uint64(b[36:])
		domain = string(b[44:])
		if end <= uint64(time.Now().Unix()) || (domain != "" && !provider.Domain(domain)) {
			return nil, "", 0, provider.ErrCert
		}
		b = b[4:36]
	} else if len(b) > 36 && string(b[:4]) == "XSK3" {
		domain = string(b[36:])
		if !provider.Domain(domain) {
			return nil, "", 0, provider.ErrCert
		}
		b = b[4:36]
	}
	if len(b) != 32 {
		return nil, "", 0, provider.ErrCert
	}
	return ed25519.NewKeyFromSeed(b), domain, end, nil
}
func writeRoot(path, domain string, sk ed25519.PrivateKey) error {
	data := append([]byte("XSK4"), sk.Seed()...)
	data = binary.BigEndian.AppendUint64(data, provider.RootEnd(time.Now()))
	data = append(data, domain...)
	defer clear(data)
	return exclusive(path, data)
}
func rotateRoot(old, path string) error {
	sk, domain, end, e := readCA(old)
	if e != nil {
		return e
	}
	defer clear(sk)
	pub, next, e := ed25519.GenerateKey(nil)
	if e != nil {
		return e
	}
	defer clear(next)
	now := time.Now()
	cross := provider.Cert{Name: domain, Key: [32]byte(pub), Role: provider.Cross, Rights: 31, Start: uint64(now.Unix()), End: uint64(now.Add(provider.Overlap).Unix())}
	if cross.End > end {
		return provider.ErrCert
	}
	b, e := cross.Sign(sk)
	if e != nil {
		return e
	}
	if e = writeRoot(path, domain, next); e != nil {
		return e
	}
	fmt.Printf("%s\n%x\n", conf.KeyEncode([32]byte(pub)), b)
	return nil
}
func cmdCA(a []string) error {
	if len(a) > 0 && a[0] == "nodes" {
		return signNodes(a[1:])
	}
	if len(a) == 3 && a[0] == "rotate-root" {
		return rotateRoot(a[1], a[2])
	}
	usage := errors.New("ca rotate-root СТАРЫЙ НОВЫЙ | ca init ФАЙЛ [ДОМЕН] | ca {intermediate|rotate|device|hub|admin} ФАЙЛ КЛЮЧ МАСКА [СРОК] [ЦЕПОЧКА_HEX] [ИМЯ.xst] | ca revoke КЛЮЧ | ca nodes КЛЮЧ_CA ФАЙЛ СРОК ЗАПИСЬ...")
	if (len(a) == 2 || len(a) == 3) && a[0] == "init" {
		pub, priv, e := ed25519.GenerateKey(nil)
		if e != nil {
			return e
		}
		defer clear(priv)
		domain := ""
		if len(a) == 3 {
			domain = a[2]
			if !provider.Domain(domain) {
				return usage
			}
		}
		if e = writeRoot(a[1], domain, priv); e != nil {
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
	var name string
	if len(a) >= 5 && (a[0] == "hub" && strings.HasSuffix(a[len(a)-1], ".xst") || strings.HasPrefix(a[len(a)-1], "domain=")) {
		name = strings.TrimPrefix(a[len(a)-1], "domain=")
		a = a[:len(a)-1]
		if name == "" {
			return usage
		}
	}
	if len(a) < 4 || len(a) > 6 {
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
	ttl := provider.Lifetime(role)
	if len(a) > 4 && len(a[4]) >= provider.Size*2 && len(a) == 5 {
		a = append(a[:4], "default", a[4])
	}
	if len(a) > 4 && a[4] != "default" {
		ttl, e = time.ParseDuration(a[4])
	}
	if e != nil || ttl < time.Second || role == 0 {
		return usage
	}
	sk, domain, end, e := readCA(a[1])
	if e != nil {
		return e
	}
	defer clear(sk)
	now := uint64(time.Now().Unix())
	if domain != "" {
		switch role {
		case provider.Intermediate, provider.Cross:
			if name == "" {
				name = domain
			}
			if name != domain && !strings.HasSuffix(name, "."+domain) {
				return provider.ErrCert
			}
		case provider.Hub:
			if _, d, ok := provider.SplitName(name); !ok || d != domain && !strings.HasSuffix(d, "."+domain) {
				return provider.ErrCert
			}
		}
	}
	c := provider.Cert{Name: name, Role: role, Key: key, Rights: uint16(rights), Start: now, End: now + uint64(ttl/time.Second)}
	if c.End > end {
		return provider.ErrCert
	}
	var parent []byte
	if len(a) == 6 {
		parent, e = hex.DecodeString(a[5])
		if e != nil || len(parent) == 0 {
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
