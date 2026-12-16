package node

import (
	"github.com/splify2/xsteer/bootstrap"
	"github.com/splify2/xsteer/conf"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestNATRules(t *testing.T) {
	pool := netip.MustParsePrefix("10.61.0.0/16")
	b := natRules(pool, netip.MustParsePrefix("192.0.2.29/24"))
	if !strings.Contains(b, "ip daddr 192.0.2.0/24 drop") {
		t.Fatal(b)
	}
	for _, pool := range []string{"172.16.0.0/11", "192.168.0.0/13", "10.77.1.1/16", "10.0.0.0/32", "fd00::/64"} {
		c := Config{Pool: pool}
		if c.configureEgress() == nil {
			t.Error(pool)
		}
	}
	if a := systemResolver("# nameserver 1.2.3.4\nnameserver ::1\nnameserver 127.0.0.11 # docker"); a == nil || a.String() != "127.0.0.11:53" {
		t.Fatal(a)
	}
	for _, want := range []string{"create table inet xnode", "10.61.0.0/16", "iifname \"xnode0\" drop", "meta nfproto != ipv4 drop", "ct state established,related", "masquerade", "169.254.0.0/16", "100.64.0.0/10", "172.16.0.0/12"} {
		if !strings.Contains(b, want) {
			t.Error(want)
		}
	}
	for _, raw := range []string{"127.0.0.1", "169.254.169.254", "100.100.100.200", "192.168.10.1", "10.0.0.1", "172.16.0.5", "168.63.129.16", "::1", "ff02::1"} {
		if publicIP(netip.MustParseAddr(raw)) {
			t.Error(raw)
		}
	}
	var u usage
	at := time.Now()
	if !u.account(1400, 8, false, at) || u.account(1400, 8, true, at) || !u.account(1400, 8, true, at.Add(2*time.Second)) || u.Up != 1400 || u.Down != 1400 {
		t.Fatal(u)
	}
}
func TestExitPolicy(t *testing.T) {
	cfg := config(t)
	cfg.Pool = "10.93.0.0/24"
	cfg.Egress = "off"
	n, err := Open(cfg, "", "")
	if err != nil {
		t.Fatal(err)
	}
	start(t, n)
	g := grant()
	g.Full = true
	g.Exit = n.id
	link, err := n.issue(g, "", "")
	if err != nil {
		t.Fatal(err)
	}
	profile, err := bootstrap.Import(t.Context(), link, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	c, k, err := conf.Parse(profile, conf.RoleSpoke)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Wipe()
	if c.Addr != 0x0a5d0002 || c.AddrPlen != 24 || c.Peers[0].Allowed[0].Plen != 0 {
		t.Fatal("адрес или маршрут")
	}
	n.mu.Lock()
	d := n.data.Network.Devices[0]
	n.mu.Unlock()
	if !d.Egress {
		t.Fatal("выход")
	}
	pkt := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 10, 93, 0, 2, 8, 8, 8, 8}
	if n.Allow(0, pkt, false, true) {
		t.Fatal("egress=off")
	}
	test := &Node{id: n.id, cfg: Config{Egress: "nat"}, traffic: map[string]usage{}}
	n.mu.Lock()
	test.data = n.data
	n.mu.Unlock()
	if !test.Allow(0, pkt, false, true) || test.Allow(1, pkt, false, true) {
		t.Fatal("права")
	}
	if _, err := n.web.action("egress", "", &http.Request{PostForm: url.Values{"id": {d.ID}, "kbps": {"32"}}}); err != nil {
		t.Fatal(err)
	}
	second, err := Open(cfg, "", "")
	if err != nil {
		t.Fatal(err)
	}
	second.cfg.Egress = "nat"
	if second.Allow(0, pkt, false, true) || second.data.Network.prefix(0) != "10.93.0.2/24" {
		t.Fatal("изменение политики")
	}
}

func TestDockerForward(t *testing.T) {
	pool := netip.MustParsePrefix("10.61.0.0/16")
	for _, fail := range []bool{false, true} {
		var changes []string
		run := func(args ...string) (string, error) {
			switch args[0] {
			case "-S":
				return "-P FORWARD DROP\n-A FORWARD -j DOCKER-USER\n", nil
			case "-C":
				return "", denied
			case "-I":
				if fail && args[2] == "-o" {
					return "", denied
				}
			}
			changes = append(changes, strings.Join(args, " "))
			return "", nil
		}
		undo, err := allowForward(run, pool)
		if (err != nil) != fail || undo() != nil {
			t.Fatal(err)
		}
		count := 2
		if fail {
			count = 1
		}
		if len(changes) != count*2 {
			t.Fatal(changes)
		}
		for i, rule := range changes[:count] {
			if !strings.HasPrefix(rule, "-I DOCKER-USER ") || !strings.Contains(rule, "xnode0") || !strings.Contains(rule, pool.String()) || changes[i+count] != "-D"+rule[2:] {
				t.Fatal(changes)
			}
			if i == 1 && !strings.Contains(rule, "ESTABLISHED,RELATED") {
				t.Fatal(rule)
			}
		}
	}
	if forwardChain("-P FORWARD DROP\n") != "FORWARD" || forwardChain("-P FORWARD ACCEPT\n") != "" {
		t.Fatal("политика FORWARD")
	}
	drop := []byte(`{"nftables":[{"chain":{"family":"inet","hook":"forward","policy":"drop"}}]}`)
	if !otherForwardDrop(drop, true) {
		t.Fatal("нет диагностики DROP")
	}
}
