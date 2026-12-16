package conf

import (
	"crypto/ed25519"
	"encoding/hex"
	"github.com/splify2/xsteer/provider"
	"os"
	"testing"
)

func TestTLSProfile(t *testing.T) {
	k := KeyEncode([32]byte{1})
	base := "[Interface]\nPrivateKey = " + k + "\nAddress = 10.77.0.2/24\n"
	root := "ProviderRoot = " + k + "\n"
	peer := "[Peer]\nPublicKey = " + k + "\nAllowedIPs = 0.0.0.0/0\n"
	client := peer + "Endpoint = 127.0.0.1:443\n"
	_, sk, _ := ed25519.GenerateKey(nil)
	leaf, _ := (provider.Cert{Role: provider.Hub, Rights: 1, End: 10, Key: [32]byte{1}}).Sign(sk)
	hub := "ListenPort = 443\nCertificate = " + hex.EncodeToString(leaf) + "\n" + peer
	name, ca := "TLSName = hub.example\n", "TLSCAFile = roots.pem\n"
	cert, key := "TLSCertFile = cert.pem\n", "TLSKeyFile = key.pem\n"
	c, s, err := Parse([]byte(base+root+name+ca+client), RoleSpoke)
	if err != nil {
		t.Fatal(err)
	}
	// enroll и revocations заново печатают профиль клиента.
	text, err := Render(c, s)
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := Parse([]byte(text), RoleSpoke)
	if err != nil || got.TLSName != "hub.example" || got.TLSCAFile != "roots.pem" {
		t.Fatalf("потеряны настройки TLS: %v", err)
	}
	if _, _, err := Parse([]byte(base+root+cert+key+hub), RoleHub); err != nil {
		t.Fatal(err)
	}
	for _, fields := range []string{root, name, root + ca, root + name + name, root + cert + key, root + name + "TLSMode = legacy\n"} {
		if _, _, err := Parse([]byte(base+fields+client), RoleSpoke); err == nil {
			t.Errorf("приняты неверные настройки клиента: %s", fields)
		}
	}
	for _, fields := range []string{cert, key, name, cert + key + key} {
		if _, _, err := Parse([]byte(base+root+fields+hub), RoleHub); err == nil {
			t.Errorf("приняты неверные настройки хаба: %s", fields)
		}
	}
}

func TestRevocationGeneration(t *testing.T) {
	path := t.TempDir() + "/revoked"
	update := func(data string) {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	update("")
	s, err := (&Conf{RevokedFile: path}).OpenTrust()
	if err != nil {
		t.Fatal(err)
	}
	_, old := s.Snapshot()
	update(KeyEncode([32]byte{1}))
	if err := s.refresh(); err != nil || old.Err() == nil {
		t.Fatal("прошлая сессия осталась активна", err)
	}
	_, current := s.Snapshot()
	update("bad")
	if s.refresh() == nil {
		t.Fatal("принят неверный список")
	}
	update("")
	if err := s.refresh(); err != nil {
		t.Fatal(err)
	}
	if snapshot, _ := s.Snapshot(); len(snapshot.Revoked) != 1 || current.Err() != nil {
		t.Fatal("снят запрет или оборвана новая сессия")
	}
}
