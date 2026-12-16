package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/provider"
)

func TestIssuerBounds(t *testing.T) {
	_, root, _ := ed25519.GenerateKey(nil)
	pub, key, _ := ed25519.GenerateKey(nil)
	path := t.TempDir() + "/issuer"
	if err := os.WriteFile(path, key.Seed(), 0600); err != nil {
		t.Fatal(err)
	}
	now := uint64(time.Now().Unix())
	parent := provider.Cert{Role: provider.Intermediate, Key: [32]byte(pub), Rights: 3, Start: now - 10, End: now + 3600}
	child := conf.KeyEncode([32]byte{8})
	for _, tc := range []struct {
		role, mask, ttl string
		accept          bool
	}{
		{"device", "1", "1m", true}, {"device", "4", "1m", false}, {"device", "1", "2h", false},
		{"intermediate", "1", "1m", false}, {"rotate", "1", "1m", false},
	} {
		chain, err := parent.Sign(root)
		if err != nil {
			t.Fatal(err)
		}
		if e := cmdCA([]string{tc.role, path, child, tc.mask, tc.ttl, hex.EncodeToString(chain)}); (e == nil) != tc.accept {
			t.Errorf("%+v, ошибка %v", tc, e)
		}
	}
}

func TestRootLifetime(t *testing.T) {
	dir := t.TempDir()
	first, second := dir+"/old", dir+"/new"
	if err := cmdCA([]string{"init", first, "example"}); err != nil {
		t.Fatal(err)
	}
	_, name, end, err := readCA(first)
	if err != nil || name != "example" || end+2 < provider.RootEnd(time.Now()) {
		t.Fatal(name, end, err)
	}
	if err = cmdCA([]string{"rotate-root", first, second}); err != nil {
		t.Fatal(err)
	}
	if err = cmdCA([]string{"hub", second, conf.KeyEncode([32]byte{1}), "31", "aa.example.xst"}); err != nil {
		t.Fatal(err)
	}
	if cmdCA([]string{"rotate-root", first, second}) == nil {
		t.Fatal("перезапись ключа")
	}
}
