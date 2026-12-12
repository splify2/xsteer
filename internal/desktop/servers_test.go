package desktop

import (
	"testing"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/xlink"
)

func TestServerList(t *testing.T) {
	d := xlink.Directory{Nodes: []xlink.Node{
		{Name: "aa.test.xst", DisplayName: "Хельсинки", Country: "FI"},
		{Name: "bb.test.xst", Country: "NL"},
		{Name: "cc.test.xst", DisplayName: "Турку", Country: "FI"},
	}}
	p := Profile{AutoServer: true}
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
	p.AutoServer = false
	if p.Choose(rtt).Selected != 0 {
		t.Fatal("подменён ручной выбор")
	}
}
