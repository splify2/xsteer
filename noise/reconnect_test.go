package noise

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/splify2/xsteer/chello"
	"github.com/splify2/xsteer/wire"
)

func TestReconnectVectors(t *testing.T) {
	b, e := os.ReadFile("../testdata/admission.json")
	if e != nil {
		t.Fatal(e)
	}
	var vectors []struct {
		HubPrivate, DevicePublic, IP, Token, CK, Suite, Extension, Nonce, Digest, ServerFinished string
		Issued                                                                                   int64
	}
	if e = json.Unmarshal(b, &vectors); e != nil || len(vectors) != 2 {
		t.Fatal(e)
	}
	decode := func(s string) [32]byte {
		key, e := hex.DecodeString(s)
		if e != nil || len(key) != 32 {
			t.Fatal("ключ", e)
		}
		return [32]byte(key)
	}
	for _, v := range vectors {
		t.Run(v.Suite, func(t *testing.T) {
			ip := netip.MustParseAddr(v.IP)
			hs := HS{sPriv: decode(v.HubPrivate), PeerStatic: decode(v.DevicePublic), ck: decode(v.CK), aead: AEADChaCha}
			defer hs.Wipe()
			if v.Suite == "AES-128-GCM" {
				hs.aead = AEADAES128
			}
			token := makeToken(hs.sPriv, hs.PeerStatic, ip, v.Issued)
			if hex.EncodeToString(token[:]) != v.Token || v.ServerFinished != v.Digest+v.Token {
				t.Fatal("жетон", token)
			}
			var sealed [sealedToken]byte
			if e := hs.sealReconnect(sealed[:], token); e != nil || hex.EncodeToString(sealed[:]) != v.Extension {
				t.Fatal("расширение", e, sealed)
			}
			k, e := hs.authKey()
			if e != nil {
				t.Fatal(e)
			}
			defer k.Close()
			nonce := k.nonce(1)
			if hex.EncodeToString(nonce[:]) != v.Nonce {
				t.Fatal("nonce")
			}
			hs.readReconnect(k, sealed[:])
			check := func(ip netip.Addr, delta int64, want bool) {
				t.Helper()
				offered, ok := hs.CheckReconnect(ip, time.Unix(v.Issued+delta, 0))
				if !offered || ok != want {
					t.Fatal(ip, delta, ok)
				}
			}
			check(ip, 0, true)
			check(ip, 599, true)
			check(ip, 600, false)
			check(ip, -1, false)
			check(ip.Next(), 1, false)
			hs.PeerStatic[1] ^= 1
			check(ip, 1, false)
			hs.PeerStatic[1] ^= 1
			hs.sPriv[1] ^= 1
			check(ip, 1, false)
			hs.sPriv[1] ^= 1
			hs.token[10] ^= 1
			check(ip, 1, false)
			for _, size := range []int{0, sealedToken - 1, sealedToken} {
				tampered := HS{sPriv: hs.sPriv, PeerStatic: hs.PeerStatic}
				sealed[0] ^= 0x40
				tampered.readReconnect(k, sealed[:size])
				if offered, valid := tampered.CheckReconnect(ip, time.Unix(v.Issued, 0)); !offered || valid {
					t.Fatal(size)
				}
			}
		})
	}
}

func TestReconnectHello(t *testing.T) {
	var hub, dev [32]byte
	rand.Read(hub[:])
	rand.Read(dev[:])
	hp, _ := pubOf(hub)
	dp, _ := pubOf(dev)
	now := time.Now()
	ip := netip.MustParseAddr("198.51.100.17")
	for _, want := range []bool{false, true} {
		if want {
			(tokenID{hp, dp}).store(makeToken(hub, dp, ip, now.Unix()))
		}
		cli, srv := HS{Provider: true}, HS{Provider: true}
		rec, e := cli.ClientHello(dev, hp, "localhost", wire.MTUDefault, 3, true, false, nil)
		if e != nil {
			t.Fatal(e)
		}
		if e = srv.ServerRead(hub, rec, nil); e != nil {
			t.Fatal(e)
		}
		offered, ok := srv.CheckReconnect(ip, now)
		if offered != want || ok != want || srv.Peer.ConnID() != 3 {
			t.Fatal("приём", want, offered, ok)
		}
		// Старый ответчик не предлагает расширение, IK завершается как прежде.
		reply, tx, rx, e := srv.ServerWrite(wire.MTUDefault)
		if e != nil {
			t.Fatal(e)
		}
		tx.Close()
		rx.Close()
		tx, rx, _, e = cli.ClientFinish(reply)
		if e != nil || cli.Peer.Flags&FlagReconnect != 0 {
			t.Fatal("старый ответ", e)
		}
		tx.Close()
		rx.Close()
		cli.Wipe()
		srv.Wipe()
		if want {
			ref, _ := chello.Parse(rec)
			rec[ref.ECHOff+echUsed] ^= 1
			if srv.ServerRead(hub, rec, nil) == nil {
				t.Fatal("изменение расширения не замечено")
			}
			srv.Wipe()
		}
	}
}
