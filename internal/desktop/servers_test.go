package desktop

import (
	"net/netip"
	"testing"
	"time"

	"github.com/splify2/xsteer/client"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/xlink"
)

func TestServerList(t *testing.T) {
	d := xlink.Directory{Nodes: []xlink.Node{
		{Name: "aa.test.xst", DisplayName: "Хельсинки", Country: "FI"},
		{Name: "bb.test.xst", Country: "NL"},
		{Name: "cc.test.xst", DisplayName: "Турку", Country: "FI"},
	}}
	p := Profile{AutoNode: true}
	for i := range d.Nodes {
		n := &d.Nodes[i]
		n.Key[0] = byte(i + 1)
		p.Nodes = append(p.Nodes, Node{n.Name, conf.KeyEncodeURL(n.Key)})
	}
	rtt := map[string]time.Duration{"aa.test.xst": 40 * time.Millisecond, "cc.test.xst": 12 * time.Millisecond}
	rows := p.Servers(d, rtt)
	if len(rows) != 4 || rows[0].Index != -1 || rows[1].Name != "bb.test.xst" || rows[1].Group != "" ||
		rows[2].Index != 0 || rows[2].Name != "Хельсинки" || rows[2].Group != "Финляндия" || rows[3].Group != "" || rows[3].RTT != 12*time.Millisecond {
		t.Fatal(rows)
	}
	if p.Choose(rtt).Selected != 2 || p.Choose(nil).Selected != 0 {
		t.Fatal("автовыбор")
	}
	p.AutoNode = false
	if p.Choose(rtt).Selected != 0 {
		t.Fatal("подменён ручной выбор")
	}
}

func TestRoutingEndpointAndStatus(t *testing.T) {
	a, b := netip.MustParseAddrPort("192.0.2.1:443"), netip.MustParseAddrPort("192.0.2.2:8443")
	permits := endpoints{a: true, b: true}
	rules := permits.extend(nil, a, "svc")
	if len(rules) != 1 || !rules[0].Allow || rules[0].App != "svc" || rules[0].Remote != netip.PrefixFrom(b.Addr(), 32) || rules[0].Port != b.Port() || permits.permits(netip.AddrPortFrom(b.Addr(), 443)) {
		t.Fatal(rules)
	}
	key := [32]byte{123}
	p := Profile{AutoNode: true, Nodes: []Node{{"aa", "a"}, {"ac", conf.KeyEncodeURL(key)}}}
	c := NewController(nil)
	c.directory = xlink.Directory{Nodes: []xlink.Node{{Key: key, Name: "ac", DisplayName: "Запасной", Country: "DE"}}}
	c.live.Store(&p)
	var info client.StreamInfo
	info.Channel.Peer.Key = key
	info.Channel.Peer.Name = "ac"
	info.Connection = 1
	c.Negotiated(info)
	if c.live.Load().Selected != 0 {
		t.Fatal("дополнительное соединение сменило выход")
	}
	info.Connection = 0
	c.Negotiated(info)
	if s := c.Snapshot(); s.Endpoint != "ac" || s.DisplayName != "Запасной" || s.Country != "DE" || c.live.Load().Selected != 1 {
		t.Fatal(s)
	}
	p.AutoNode = false
	c.live.Store(&p)
	c.Negotiated(info)
	if c.live.Load().Selected != 0 {
		t.Fatal("ручной выбор изменён")
	}
}
