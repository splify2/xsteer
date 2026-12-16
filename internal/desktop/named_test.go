package desktop

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/invite"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
)

func TestNamedProfile256(t *testing.T) {
	pub, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := uint64(time.Now().Unix())
	d := xlink.Directory{Start: now - 1, End: now + 3600}
	for i := range xlink.MaxNodes {
		v := xlink.Node{Name: fmt.Sprintf("n%03d-%s.lab.xst", i, strings.Repeat("x", 58)), Key: [32]byte{1, byte(i)}, Modes: 3, Addr: netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(1000+i))}
		d.Nodes = append(d.Nodes, v)
	}
	signed, e := d.Sign(sk)
	if e != nil {
		t.Fatal(e)
	}
	sec := &conf.Secrets{HasPriv: true}
	rand.Read(sec.Priv[:])
	defer sec.Wipe()
	chain, e := (provider.Cert{Role: provider.Device, Rights: 3, Key: Public(sec), Start: d.Start, End: d.End}).Sign(sk)
	if e != nil {
		t.Fatal(e)
	}
	cfg := &conf.Conf{Provider: true, Trust: provider.Trust{Root: [32]byte(pub), Chain: chain},
		TLSName: "192.0.2.1", Transport: "auto", SignedNodes: signed, Addr: 0x0a4d0002, AddrPlen: 14,
		Peers: []conf.Peer{{Pub: d.Nodes[0].Key, Endpoint: "192.0.2.1", EndpointPort: 1000, Allowed: []conf.Allowed{{Net: 0x0a4c0000, Mask: 0xfffc0000, Plen: 14}}}}}
	d.Bind(&cfg.Trust)
	profile, e := conf.Render(cfg, sec)
	if e != nil {
		t.Fatal(e)
	}
	link, e := invite.Seal(invite.Device, []byte(profile), "")
	if e != nil || len(link) != invite.MaxLength {
		t.Fatal(e, len(link))
	}
	raw, err := ReadImport(strings.NewReader(link))
	if err != nil {
		t.Fatal(err)
	}
	p, e := Import(t.Context(), raw, "", nil)
	if e != nil || len(p.Nodes) != 256 {
		t.Fatal(e, len(p.Nodes))
	}
	p.Selected = 255
	c, s, e := p.Open()
	if e != nil {
		t.Fatal(e)
	}
	defer s.Wipe()
	if c.Peers[0].Pub != d.Nodes[255].Key || c.Peers[0].EndpointPort != 1255 || c.TLSName != "192.0.2.1" {
		t.Fatal("неверная последняя нода")
	}
	p.Nodes[255].Endpoint = p.Nodes[0].Endpoint
	if _, _, e = p.Open(); e == nil {
		t.Fatal("чужая метка")
	}
}
