package client

import (
	"context"
	"errors"
	"syscall"
	"testing"
	"time"

	"github.com/splify2/xsteer/conf"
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

func TestВыборВыходаСлужбы(t *testing.T) {
	c := &Client{opt: Options{Conf: &conf.Conf{Peers: []conf.Peer{{Endpoint: "127.0.0.1"}}}}, hub: hubInfo{port: 8080, str: "127.0.0.1:8080"}}
	failure := errors.New("привязка недоступна")
	c.dialControl = func(network, address string, raw syscall.RawConn) error {
		if network != "udp4" || address != c.hub.str {
			t.Errorf("неверный адрес %s %s", network, address)
		}
		return failure
	}
	if _, e := c.streamEgress(t.Context()); !errors.Is(e, failure) {
		t.Fatal(e)
	}
}
