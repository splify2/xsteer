package client

import (
	"testing"

	"github.com/splify2/xsteer/conf"
)

func TestKillSwitchRequirements(t *testing.T) {
	profile := func() *Client {
		cfg := &conf.Conf{DNS: []string{"10.0.0.1"}, Peers: []conf.Peer{{Allowed: []conf.Allowed{{Plen: 0}}}}}
		return &Client{opt: Options{Conf: cfg, Stream: true, Routes: true, StreamPort: 443}}
	}
	if err := profile().validateLock(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Options){
		"managed": func(o *Options) { o.Managed = true },
		"split":   func(o *Options) { o.Conf.Peers[0].Allowed[0].Plen = 24 },
		"nodns":   func(o *Options) { o.Conf.DNS = nil },
		"ipv6":    func(o *Options) { o.Conf.DNS[0] = "2001:db8::1" },
		"local":   func(o *Options) { o.Conf.DNS[0] = "127.0.0.1" },
	} {
		c := profile()
		change(&c.opt)
		if c.validateLock() == nil {
			t.Errorf("принят профиль %s", name)
		}
	}
}
