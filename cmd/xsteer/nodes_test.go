package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
)

func TestSignedNodes(t *testing.T) {
	dir := t.TempDir()
	root, sk, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	key := filepath.Join(dir, "root.key")
	if e = os.WriteFile(key, sk.Seed(), 0600); e != nil {
		t.Fatal(e)
	}
	a := conf.KeyEncode([32]byte{1})
	args := []string{"nodes", key, filepath.Join(dir, "nodes.xsn"), "24h",
		a + ",192.0.2.1:8443,auto,10,90000,18000", a + ",192.0.2.1:443,tcp,10,85000,18000"}
	if e = cmdCA(args); e != nil {
		t.Fatal(e)
	}
	d, b := xlink.Load(dir, provider.Trust{Root: [32]byte(root)})
	if len(d.Nodes) != 2 || len(b) != 180 || d.Nodes[0].Modes != 3 || d.Nodes[1].Addr.Port() != 443 || d.Nodes[1].Rate != 85000 {
		t.Fatal(d)
	}
	if cmdCA(args) == nil {
		t.Fatal("перезапись действующего каталога")
	}
	args[2] = filepath.Join(dir, "bad.xsn")
	args[5] = a + ",192.0.2.1:443,tcp,101,85000,18000"
	if cmdCA(args) == nil {
		t.Fatal("принята загрузка более 100%")
	}
}
