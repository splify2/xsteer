package client

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"net/netip"
	"testing"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
)

func TestUpdatePinnedRoot(t *testing.T) {
	key := func() ([32]byte, ed25519.PrivateKey) {
		pub, priv, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		return [32]byte(pub), priv
	}
	old, sk := key()
	next, nsk := key()
	ca, isk := key()
	device, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := uint64(time.Now().Unix())
	sign := func(k [32]byte, role byte, name string, priv ed25519.PrivateKey) []byte {
		b, e := (provider.Cert{Role: role, Key: k, Name: name, Start: now - 1, End: now + 60, Rights: 31}).Sign(priv)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	leaf := sign([32]byte(device.PublicKey().Bytes()), provider.Device, "", sk)
	peer := xlink.Node{Name: "aa.test.xst", Key: [32]byte{9}, Addr: netip.MustParseAddrPort("192.0.2.1:443"), Modes: 3}
	tlsRoot := []byte("pinned")
	d := xlink.Directory{Start: now - 1, End: now + 60, Serial: 1, Main: peer.Key, Nodes: []xlink.Node{peer}, Pool: netip.MustParsePrefix("10.77.0.0/16"), SNI: []string{"test.example"}, CAHash: sha256.Sum256(tlsRoot)}
	raw, err := d.Sign(sk)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &conf.Conf{Provider: true, Trust: provider.Trust{Root: old, Chain: leaf}, SignedNodes: raw, TLSCA: tlsRoot, SNI: d.SNI[0], Peers: []conf.Peer{{Name: peer.Name, Pub: peer.Key, Endpoint: "192.0.2.1", EndpointPort: 443}}}
	priv := [32]byte(device.Bytes())
	d.Serial++
	fresh, err := d.Sign(sk)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = cfg.WithDirectory(fresh, cfg.Trust); err != nil {
		t.Fatal(err)
	}
	d.Start--
	older, err := d.Sign(sk)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = cfg.WithDirectory(older, cfg.Trust); err == nil {
		t.Fatal("принят каталог с откатом даты начала")
	}
	d.Start++
	nodes, err := d.Sign(nsk)
	if err != nil {
		t.Fatal(err)
	}
	u := conf.Credentials{Cross: sign(next, provider.Cross, "test", sk), Chain: leaf, Nodes: nodes}
	if _, err = cfg.WithCredentials(u, priv); err == nil {
		t.Fatal("перенесена старая цепочка")
	}
	u.Chain = sign([32]byte(device.PublicKey().Bytes()), provider.Device, "", nsk)
	rotated, err := cfg.WithCredentials(u, priv)
	if err != nil || rotated.Trust.Root != next {
		t.Fatal(err)
	}
	if _, err = rotated.Trust.Verify(leaf, [32]byte(device.PublicKey().Bytes()), false, provider.Tun, now); err != nil {
		t.Fatal("переходный корень не работает для пира", err)
	}
	u.Chain = leaf
	if _, err = rotated.WithCredentials(u, priv); err == nil {
		t.Fatal("возврат к прежней цепочке")
	}
	// Список отзывов должен прервать текущее поколение даже при отзыве
	// корня, после которого нельзя повторно проверить каталог.
	store, err := cfg.OpenTrust()
	if err != nil {
		t.Fatal(err)
	}
	c := Client{opt: Options{Conf: cfg, Sec: &conf.Secrets{Priv: priv}}, trust: store}
	_, generation := store.Snapshot()
	parent := sign(ca, provider.Intermediate, "test", sk)
	crl, err := (provider.Revocations{Stamp: now, Revision: 7, Entries: []provider.Revocation{{Key: old, Until: now + 50}}}).Sign(isk, parent)
	if err != nil {
		t.Fatal(err)
	}
	update := xlink.EncodeUpdate(nil, leaf, raw, crl)
	update[len(update)-1] ^= 1
	if _, _, err = c.acceptUpdate(cfg, update, 0); err == nil || generation.Err() != nil {
		t.Fatal("изменено доверие по неподписанным данным")
	}
	update[len(update)-1] ^= 1
	if _, _, err = c.acceptUpdate(cfg, update, 8); err == nil || generation.Err() != nil {
		t.Fatal("принят откат ревизии")
	}
	if _, _, err = c.acceptUpdate(cfg, update, 7); err == nil || generation.Err() == nil {
		t.Fatal("прежняя сессия осталась активна")
	}
	if trust, _ := store.Snapshot(); !trust.IsRevoked(old) {
		t.Fatal("запрет потерян")
	}
}
