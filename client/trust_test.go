package client

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
)

func TestWatchTrust(t *testing.T) {
	root, issuer, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	key, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	cert := func(role byte, pub [32]byte) []byte {
		b, e := (provider.Cert{Role: role, Key: pub, Rights: provider.Tun | provider.Link, End: uint64(time.Now().Unix()) + 3600}).Sign(issuer)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	local := [32]byte(key.PublicKey().Bytes())
	peer := [32]byte{123}
	tr := provider.Trust{Root: [32]byte(root), Chain: cert(provider.Device, local)}
	client := &Client{opt: Options{Sec: &conf.Secrets{Priv: [32]byte(key.Bytes())}}}
	client.trust, e = (&conf.Conf{Trust: tr}).OpenTrust()
	if e != nil {
		t.Fatal(e)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	_, generation := client.trust.Snapshot()
	ch := noise.Channel{Mode: noise.PathMode, Mask: provider.Tun, Peer: provider.Cert{Key: peer}}
	go client.watchTrust(ctx, generation, tr, cert(provider.Hub, peer), ch, a)
	tr.Blocked = map[[32]byte]bool{{55}: true}
	client.trust.Publish(tr)
	b.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, e := b.Read(make([]byte, 1)); !errors.Is(e, os.ErrDeadlineExceeded) {
		t.Fatal("отзыв чужого ключа оборвал сессию", e)
	}
	tr.Blocked = map[[32]byte]bool{{55}: true, peer: true}
	client.trust.Publish(tr)
	b.SetReadDeadline(time.Now().Add(time.Second))
	if _, e := b.Read(make([]byte, 1)); e == nil || errors.Is(e, os.ErrDeadlineExceeded) {
		t.Fatal("отозванный хаб остался подключён", e)
	}
}
