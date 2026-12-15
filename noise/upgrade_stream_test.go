package noise

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/wire"
)

type upgradeConn struct {
	net.Conn
	writes     int
	delayProof bool
	combined   bool
}

func (c *upgradeConn) Write(b []byte) (int, error) {
	c.writes++
	if c.writes == 2 && len(b) > finRec+wire.RecHdr {
		second := b[finRec:]
		c.combined = int(binary.BigEndian.Uint16(b[3:])) == finBody && int(binary.BigEndian.Uint16(second[3:]))+wire.RecHdr == len(second)
	}
	if c.delayProof && c.writes == 3 {
		time.Sleep(2 * time.Second)
	}
	return c.Conn.Write(b)
}

func TestUpgradeStream(t *testing.T) {
	for _, late := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			root, sk, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			start := uint64(time.Now().Unix())
			var hub, device [32]byte
			rand.Read(hub[:])
			rand.Read(device[:])
			id := func(priv [32]byte, role byte) (provider.Trust, [32]byte) {
				pub, e := pubOf(priv)
				if e != nil {
					t.Fatal(e)
				}
				chain, e := (provider.Cert{Key: pub, Role: role, Rights: provider.Tun, Start: start, End: start + 2}).Sign(sk)
				if e != nil {
					t.Fatal(e)
				}
				return provider.Trust{Root: [32]byte(root), Chain: chain}, pub
			}
			ht, host := id(hub, provider.Hub)
			dt, _ := id(device, provider.Device)
			a, b := net.Pipe()
			client, server := &upgradeConn{Conn: a}, &upgradeConn{Conn: b, delayProof: late}
			defer a.Close()
			defer b.Close()
			done := make(chan error, 1)
			go func() {
				defer b.Close()
				st := wire.NewStream(server)
				hs := HS{Provider: true}
				defer hs.Wipe()
				var header [wire.RecHdr]byte
				if e := st.ReadFull(header[:]); e != nil {
					done <- e
					return
				}
				msg := make([]byte, wire.RecHdr+int(binary.BigEndian.Uint16(header[3:])))
				copy(msg, header[:])
				if e := st.ReadFull(msg[wire.RecHdr:]); e != nil {
					done <- e
					return
				}
				if e := hs.ServerRead(hub, msg, nil); e != nil {
					done <- e
					return
				}
				answer, tx, rx, e := hs.ServerWrite(wire.MTUDefault)
				if e != nil {
					done <- e
					return
				}
				defer tx.Close()
				defer rx.Close()
				if e = st.WriteRaw(answer); e != nil {
					done <- e
					return
				}
				var proof [finRec]byte
				if e = st.ReadFull(proof[:]); e != nil {
					done <- e
					return
				}
				if _, e = hs.ServerConfirm(rx, proof[:]); e != nil {
					done <- e
					return
				}
				tx, rx, e = hs.Upgrade(st, tx, rx, ht, true, &Channel{Mask: provider.Tun})
				tx.Close()
				rx.Close()
				done <- e
			}()
			s, err := Connect(client, device, host, "localhost", dt, Channel{Mask: provider.Tun})
			if s != nil {
				s.Close()
			}
			a.Close()
			serverErr := <-done
			if !client.combined || client.writes != 3 {
				t.Fatal("записи клиента", client.writes, err, serverErr)
			}
			if late {
				if !errors.Is(err, provider.ErrCert) || !errors.Is(serverErr, provider.ErrCert) {
					t.Fatal("срок истёк во время подтверждения", err, serverErr)
				}
			} else if err != nil || serverErr != nil {
				t.Fatal(err, serverErr)
			}
		})
	}
}
