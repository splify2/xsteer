package noise

import (
	"errors"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/wire"
	"testing"
)

func TestVersions(t *testing.T) {
	host, device := [32]byte{7}, [32]byte{9}
	pub, err := pubOf(host)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []bool{false, true} {
		c := HS{Provider: v}
		defer c.Wipe()
		hello, e := c.ClientHello(device, pub, "localhost", wire.MTUDefault, 2, true, false, nil)
		if e != nil {
			t.Fatal(e)
		}
		other := HS{Provider: !v}
		defer other.Wipe()
		if e := other.ServerRead(host, hello, nil); !errors.Is(e, ErrVersion) {
			t.Fatalf("версия %v, %v", v, e)
		}
		h := HS{Provider: v}
		defer h.Wipe()
		if e := h.ServerRead(host, hello, nil); e != nil {
			t.Fatal(e)
		}
		if h.Peer.ConnID() != 2 || h.Peer.Flags&FlagSplit == 0 {
			t.Fatal("потеряны флаги")
		}
		// Ответ без согласованного бита, как от прежнего хаба.
		h.Provider = !v
		b, tx, rx, e := h.ServerWrite(wire.MTUDefault)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Close()
		defer rx.Close()
		if _, _, _, e = c.ClientFinish(b); !errors.Is(e, ErrVersion) {
			t.Fatalf("принята смена версии %v: %v", v, e)
		}
	}
}

func TestChannelModes(t *testing.T) {
	for mode := byte(0); mode <= 5; mode++ {
		for mask := uint16(0); mask <= 32; mask++ {
			want := mode == 0 && (mask == 1 || mask == 2 || mask == 4 || mask == 8 || mask == 16) ||
				mode == 1 && mask == provider.Link || mode == 2 && mask == provider.Down || mode == PathMode && mask == provider.Tun || (mode == MeshMode || mode == ProbeMode) && mask == provider.Link
			if (Channel{Mode: mode, Mask: mask}).allowed() != want {
				t.Fatal(mode, mask)
			}
		}
	}
}

func TestProviderFlags(t *testing.T) {
	host, device := [32]byte{7}, [32]byte{9}
	pub, err := pubOf(host)
	if err != nil {
		t.Fatal(err)
	}
	for id := range wire.ConnsMax {
		for _, offer := range []byte{0, FlagClasses} {
			for _, support := range []byte{0, FlagClasses} {
				c := HS{Provider: true, TunDatagrams: true, ClassFlag: offer}
				defer c.Wipe()
				hello, e := c.ClientHello(device, pub, "localhost", wire.MTUDefault, id, true, false, nil)
				if e != nil {
					t.Fatal(e)
				}
				h := HS{Provider: true, TunDatagrams: true}
				defer h.Wipe()
				if e = h.ServerRead(host, hello, nil); e != nil {
					t.Fatal(e)
				}
				if h.Peer.Flags != byte(id)|0x38|offer || h.Peer.ConnID() != id {
					t.Fatal(id, h.Peer.Flags)
				}
				h.ClassFlag, h.PathFlag = support, FlagPath
				reply, tx, rx, e := h.ServerWrite(wire.MTUDefault)
				if e != nil {
					t.Fatal(e)
				}
				tx.Close()
				rx.Close()
				tx, rx, _, e = c.ClientFinish(reply)
				if e != nil {
					t.Fatal(e)
				}
				tx.Close()
				rx.Close()
				if c.Peer.Flags != 0x78|offer&support || c.Peer.ConnID() != 0 {
					t.Fatal(id, c.Peer.Flags)
				}
			}
		}
	}
}

func TestIndependentServerFlags(t *testing.T) {
	for _, tc := range []struct {
		flags                  byte
		askToken, switchReport bool
	}{
		{0, false, false},
		{0x02, true, false},
		{0x40 | 0x02, false, false}, // xroute или xadmit до слияния
		{0x40 | 0x04, false, true},  // вложенное соединение
		{0x40 | 0x04 | 0x02, true, true},
	} {
		flags := tc.flags | FlagReceive | FlagProvider | FlagClasses | flagTunDatagram | FlagSplit
		if (Payload{Flags: flags}).supportsReconnect() != tc.askToken || (flags&FlagSwitch != 0) != tc.switchReport {
			t.Errorf("флаги ответа IK %#02x", flags)
		}
	}
}
