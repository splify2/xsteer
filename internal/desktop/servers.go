package desktop

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
)

// ServerRow.Index ссылается на порядок исходного профиля даже после
// группировки. Строка «Автоматически» не меняет список ключей.
type ServerRow struct {
	Index                int
	Name, Country, Group string
	RTT                  time.Duration
}

func (p Profile) Servers(dir xlink.Directory, rtt map[string]time.Duration) []ServerRow {
	rows := make([]ServerRow, 0, len(p.Nodes)+1)
	counts := map[string]int{}
	for i, n := range p.Nodes {
		row := ServerRow{Index: i, Name: n.Endpoint, RTT: rtt[n.Endpoint]}
		key, err := conf.KeyDecodeURL(n.Key)
		if v, ok := dir.Find(key); err == nil && ok && v.Name == n.Endpoint {
			if v.DisplayName != "" {
				row.Name = v.DisplayName
			}
			row.Country = v.Country
			if row.RTT == 0 {
				row.RTT = time.Duration(v.RTT) * time.Microsecond
			}
		}
		counts[row.Country]++
		rows = append(rows, row)
	}
	slices.SortStableFunc(rows, func(a, b ServerRow) int {
		return strings.Compare(xlink.CountryName(a.Country), xlink.CountryName(b.Country))
	})
	for i := range rows {
		code := rows[i].Country
		if code != "" && counts[code] > 1 && (i == 0 || rows[i-1].Country != code) {
			rows[i].Group = xlink.CountryName(code)
		}
	}
	return append([]ServerRow{{Index: -1, Name: "Автоматически"}}, rows...)
}

func (p Profile) Choose(rtt map[string]time.Duration) Profile {
	if p.AutoNode {
		var best time.Duration
		for i, node := range p.Nodes {
			if d := rtt[node.Endpoint]; d > 0 && (best == 0 || d < best) {
				p.Selected, best = i, d
			}
		}
	}
	return p
}

// Latencies измеряет только обмен xlink после аутентификации. Нет
// обращения к публичному DNS и нет передачи пробного трафика xtun.
func (p Profile) Latencies(ctx context.Context) map[string]time.Duration {
	out := make(map[string]time.Duration)
	c, s, err := p.Open()
	if err != nil {
		return out
	}
	defer s.Wipe()
	if p.AwaitingAddress || len(c.SignedNodes) < 4 || c.SignedNodes[3] != '5' || !noise.SupportsPath(c.Trust) {
		return out
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	var mu sync.Mutex
	slots := make(chan struct{}, 8)
	for i, node := range p.Nodes {
		if ctx.Err() != nil {
			break
		}
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			probe, stop := context.WithTimeout(ctx, 2500*time.Millisecond)
			defer stop()
			selected := p
			selected.Selected = i
			x, err := selected.connect(probe, noise.Channel{Mask: provider.Link}, nil)
			if err != nil {
				return
			}
			defer x.close()
			start := time.Now()
			if x.Write(xlink.PingOp, 1, nil) != nil {
				return
			}
			f, b, err := x.Read()
			dt := time.Since(start)
			if err == nil && len(b) == 0 && f.ID == 1 && f.Op == xlink.PingOp {
				mu.Lock()
				out[node.Endpoint] = dt
				mu.Unlock()
				x.Write(4, 1, nil)
			}
		})
	}
	wg.Wait()
	return out
}

func (p Profile) ApplyDirectory(raw []byte) (Profile, error) {
	c, s, err := p.Open()
	if err != nil {
		return p, err
	}
	defer s.Wipe()
	if p.AutoNode {
		c = c.RoutingBase(raw, c.Trust)
	}
	next, d, err := c.WithDirectory(raw, c.Trust)
	if err != nil {
		return p, err
	}
	updated := p
	updated.Nodes = make([]Node, 0, len(d.Nodes))
	for i, n := range d.Nodes {
		updated.Nodes = append(updated.Nodes, Node{n.Name, conf.KeyEncodeURL(n.Key)})
		if n.Key == c.Peers[0].Pub {
			updated.Selected = i
		}
	}
	return updated.save(next, s)
}

func (s *Status) server(c *conf.Conf) xlink.Directory {
	d, err := xlink.Verify(c.SignedNodes, c.Trust, uint64(time.Now().Unix()))
	if err != nil {
		return xlink.Directory{}
	}
	if n, ok := d.Find(c.Peers[0].Pub); ok {
		s.DisplayName, s.Country = n.DisplayName, n.Country
	}
	return d
}

func (p Profile) endpoints(c *conf.Conf) endpoints {
	out := make(endpoints)
	if !p.AutoNode || !c.Provider {
		return out
	}
	d, err := xlink.Verify(c.SignedNodes, c.Trust, uint64(time.Now().Unix()))
	if err == nil && d.Serial != 0 {
		for _, n := range d.Nodes {
			out[n.Addr] = true
		}
	}
	return out
}
