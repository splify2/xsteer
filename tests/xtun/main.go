// Генерирует временную пару профилей xsteer 2 и каталог для изолированного стенда.
package main

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	dir := os.Args[1]
	if len(os.Args) > 2 && os.Args[2] == "probe" {
		cfg, sec, e := conf.Load(filepath.Join(dir, "mesh.conf"), conf.RoleHub)
		check(e)
		list, _ := xlink.Load(dir, cfg.Trust)
		target := list.Nodes[0]
		d := xlink.Dialer{Priv: sec.Priv, Exit: target.Key, Trust: cfg.Trust, SNI: "localhost"}
		p := xlink.Path{Key: target.Key, Addr: target.Addr, Transport: 1}
		q, _, e := d.Probe(context.Background(), p, true, xlink.Report{})
		check(e)
		fmt.Printf("Probe RTT %d us, %d kbit/s\n", q.RTT, q.Rate)
		v, e := d.MeasureUplink(context.Background(), p)
		check(e)
		fmt.Printf("MeasureUplink %d kbit/s\n", v)
		return
	}
	root, key, e := ed25519.GenerateKey(rand.Reader)
	check(e)
	now := uint64(time.Now().Unix())
	identity := func(role byte) (string, [32]byte) {
		k, e := ecdh.X25519().GenerateKey(rand.Reader)
		check(e)
		pub := [32]byte(k.PublicKey().Bytes())
		cert, e := (provider.Cert{Role: role, Rights: provider.Tun | provider.Link, Key: pub, End: now + 3600}).Sign(key)
		check(e)
		return fmt.Sprintf("[Interface]\nPrivateKey = %s\nProviderRoot = %s\nCertificate = %x\nTLSMode = legacy\n", conf.KeyEncode([32]byte(k.Bytes())), conf.KeyEncode([32]byte(root)), cert), pub
	}
	h, hp := identity(provider.Hub)
	c, cp := identity(provider.Device)
	m, mp := identity(provider.Hub)
	nodes, e := (xlink.Directory{Start: now, End: now + 3600, Nodes: []xlink.Node{
		// Хаб слушает и TCP, и QUIC. После первого отчёта xlink использует эту маску.
		{Key: hp, Addr: netip.MustParseAddrPort("10.212.1.1:4455"), Modes: 3},
		{Key: mp, Addr: netip.MustParseAddrPort("10.212.1.2:4455"), Modes: 1},
	}}).Sign(key)
	check(e)
	check(os.WriteFile(filepath.Join(dir, "nodes.xsn"), nodes, 0600))
	save := func(name, b string) { check(os.WriteFile(filepath.Join(dir, name+".conf"), []byte(b), 0600)) }
	hub := "ServiceDir = " + dir + "\nAddress = 10.79.0.1/24\nListenPort = 4455\nLinkKbps = 1000000\n[Peer]\nPublicKey = " + conf.KeyEncode(cp) + "\nAllowedIPs = 10.79.0.2/32\n"
	save("mesh", m+hub)
	save("hub", h+hub)
	for _, mode := range []string{"tcp", "quic", "auto"} {
		save(mode, c+"Address = 10.79.0.2/24\nSNI = localhost\nTransport = "+mode+"\n[Peer]\nPublicKey = "+conf.KeyEncode(hp)+"\nEndpoint = 10.212.1.1:4455\nAllowedIPs = 10.79.0.0/24\n")
	}
}
