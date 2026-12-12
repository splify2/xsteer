package client

import (
	"context"
	"testing"
	"time"
)

func TestИзмерениеПотока(t *testing.T) {
	h := newStubHub(t)
	opt := standStreamClient(t, h).opt
	var got StreamInfo
	opt.Negotiated = func(i StreamInfo) { got = i }
	m, err := MeasureStream(t.Context(), opt)
	if err != nil || got.Cipher == "" || got.Transport != "tcp" || m.Sent != 261 || m.Received != m.Sent || m.RTT <= 0 || m.UploadMbps <= 0 {
		t.Fatal(m, err)
	}
	h.mute.Store(true)
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if m, err = MeasureStream(ctx, opt); err == nil || m.Received != 0 {
		t.Fatal(m, err)
	}
}
