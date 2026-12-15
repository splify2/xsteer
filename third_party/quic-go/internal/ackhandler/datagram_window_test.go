package ackhandler

import (
	"testing"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/utils"
)

func TestDatagramWindow(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		h := NewReceivedPacketHandler(utils.DefaultLogger)
		if enabled {
			h.RetainDatagrams()
		}
		const level = protocol.Encryption1RTT
		for _, n := range []protocol.PacketNumber{1000, 3000} {
			if err := h.ReceivedPacket(n, 0, level, monotime.Now(), true); err != nil {
				t.Fatal(err)
			}
		}
		h.IgnorePacketsBelow(3001)
		if !h.IsPotentiallyDuplicate(1000, level) || !h.IsPotentiallyDuplicate(3000, level) || !h.IsPotentiallyDuplicate(952, level) || h.IsPotentiallyDuplicate(953, level) == enabled {
			t.Fatal(enabled)
		}
	}
}
