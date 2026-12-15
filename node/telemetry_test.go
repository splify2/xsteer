package node

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/splify2/xsteer/bootstrap"
	"github.com/splify2/xsteer/client"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/internal/desktop"
	"github.com/splify2/xsteer/tun"
	"github.com/splify2/xsteer/xlink"
)

func TestOldCongestionAndExpiry(t *testing.T) {
	n := Node{id: "aa", stats: map[string]Metrics{}}
	for range 30 {
		n.recordReport("speed", xlink.Report{Rate: 72000, RTT: 81000, Class: xlink.Congestion, Confidence: 80})
	}
	n.recordReport("idle", xlink.Report{RTT: 32000})
	if n.paths["speed"].Confidence != 0 || n.paths["idle"].Sample.RTT != 32000 {
		t.Fatal(n.paths)
	}
	n.recordReport("idle", xlink.Report{Class: xlink.Endpoint, Confidence: 90, Connection: 1})
	if n.paths["idle"].Confidence != 0 {
		t.Fatal("смешаны измерения соединений")
	}
	m := Metrics{Slow: 2, Confidence: 80, Measured: 100, Rate: 10000}
	if m.fresh(101).Confidence != 0 {
		t.Fatal("нет подключений")
	}
	m.Connections = 1
	if m.fresh(112).Rate != 0 || m.fresh(111).Confidence == 0 {
		t.Fatal("срок отчёта")
	}
	v := n.paths["speed"].devicePath
	if v.display(v.At+pathTTL).At != 0 {
		t.Fatal("устаревший замер")
	}
}

func TestDirectoryRemovalAndHistory(t *testing.T) {
	testFailover(t, false)
}

func TestNodeUnavailable(t *testing.T) {
	testFailover(t, true)
}

func testFailover(t *testing.T, unavailable bool) {
	a, e := Open(config(t), "", "")
	if e != nil {
		t.Fatal(e)
	}
	ctx, stop := context.WithCancel(t.Context())
	stopped := make(chan error, 1)
	go func() { stopped <- a.Run(ctx) }()
	t.Cleanup(func() {
		stop()
		if err := <-stopped; err != nil {
			t.Error(err)
		}
	})
	wait(t, func() bool {
		nc, err := net.DialTimeout("tcp", a.cfg.address(a.cfg.Hub).String(), 100*time.Millisecond)
		if err != nil {
			return false
		}
		nc.Close()
		return true
	})
	g := grant()
	g.Role = "join"
	join, e := a.issue(g, "", "")
	if e != nil {
		t.Fatal(e)
	}
	b, e := Open(config(t), join, "")
	if e != nil {
		t.Fatal(e)
	}
	start(t, b)
	wait(t, func() bool { a.mu.Lock(); defer a.mu.Unlock(); return a.stats[b.id].Seen != 0 })
	app := desktop.NewController(nil)
	run := func(pin bool, state string) (*client.Client, string) {
		link, e := a.issue(grant(), "", "")
		if e != nil {
			t.Fatal(e)
		}
		raw, e := bootstrap.Import(t.Context(), link, "", nil)
		if e != nil {
			t.Fatal(e)
		}
		c, k, e := conf.Parse(raw, conf.RoleSpoke)
		if e != nil {
			t.Fatal(e)
		}
		if e = b.syncOnce(t.Context()); e != nil {
			t.Fatal(e)
		}
		list, e := xlink.Verify(c.SignedNodes, c.Trust, uint64(now()))
		if e != nil {
			t.Fatal(e)
		}
		home := list.Nodes[0]
		if id(home.Key) != a.id {
			t.Fatal("первый выход", home)
		}
		c.Peers[0].Pub, c.Peers[0].Endpoint, c.Peers[0].EndpointPort, c.Peers[0].Name = home.Key, home.Addr.Addr().String(), int(home.Addr.Port()), home.Name
		c.Transport = "tcp"
		ctx, cancel := context.WithCancel(t.Context())
		ready := make(chan *client.Client, 1)
		done := make(chan error, 1)
		opt := client.Options{Managed: true, NoNetWatch: true, Pinned: pin, StatePath: state, Conns: 1, Devs: []tun.Device{&testDevice{}}, Conf: c, Sec: k, Logf: app.Logf, Ready: func(v *client.Client) { ready <- v }}
		go func() { done <- client.Run(ctx, opt) }()
		var live *client.Client
		select {
		case live = <-ready:
		case e := <-done:
			cancel()
			t.Fatal(e)
		}
		t.Cleanup(func() { cancel(); <-done; k.Wipe() })
		wait(t, func() bool { return live.StateNow().Up })
		return live, id(pub(k.Priv))
	}
	path := filepath.Join(t.TempDir(), "state.json")
	auto, device := run(false, path)
	pinned, _ := run(true, "")
	edit := func(hide string) {
		_, e := a.web.action("directory", "", &http.Request{PostForm: url.Values{"id": {a.id}, "port": {strconv.Itoa(a.cfg.Hub)}, "link": {"123456"}, "disabled": {hide}}})
		if e != nil {
			t.Fatal(e)
		}
		if e = b.syncOnce(t.Context()); e != nil {
			t.Fatal(e)
		}
	}
	edit("")
	wait(t, func() bool { a.mu.Lock(); defer a.mu.Unlock(); return a.pending(&a.data.Network) == 0 })
	if len(auto.StateNow().Switches) != 0 || len(pinned.StateNow().Switches) != 0 {
		t.Fatal("смена из-за LinkKbps")
	}
	reason := xlink.Removed
	panel := a
	if unavailable {
		reason = xlink.Down
		panel = b
		stop()
	} else {
		edit("yes")
	}
	wait(t, func() bool { return len(auto.StateNow().Switches) > 0 && !pinned.StateNow().Up })
	wait(t, func() bool {
		panel.mu.Lock()
		defer panel.mu.Unlock()
		v := panel.paths[device]
		return v != nil && v.Exit == b.id && len(v.Events) > 0
	})
	if len(pinned.StateNow().Switches) > 0 || pinned.StateNow().Up {
		t.Fatal("подменён закреплённый выход")
	}
	var state client.State
	wait(t, func() bool {
		raw, e := os.ReadFile(path)
		return e == nil && json.Unmarshal(raw, &state) == nil && len(state.Switches) > 0
	})
	ev := state.Switches[0]
	if len(state.Switches) != 1 || ev.Reason != reason || ev.From.Exit != netip.MustParseAddrPort(a.cfg.address(a.cfg.Hub).String()) || ev.To.Exit.Port() != uint16(b.cfg.Hub) {
		t.Fatal(state)
	}
	wait(t, func() bool {
		raw, err := os.ReadFile(b.path("objects/xlink.json"))
		if err != nil {
			return false
		}
		var rows map[string]struct{ Switches []xlink.Switch }
		if json.Unmarshal(raw, &rows) != nil {
			return false
		}
		for _, r := range rows {
			if len(r.Switches) == 1 && r.Switches[0] == ev {
				return true
			}
		}
		return false
	})
	w := httptest.NewRecorder()
	panel.web.render(w, true, "", "", "", url.Values{})
	for _, word := range []string{"Причина выбора", "Последняя смена пути", ev.Reason.Text(), ev.From.Exit.String(), ev.To.Exit.String(), "RTT"} {
		if !strings.Contains(w.Body.String(), word) {
			t.Errorf("в панели нет %q", word)
		}
	}
	log := strings.Join(app.Snapshot().Log, "\n")
	for _, word := range []string{ev.Reason.Text(), "RTT", "→", "потери", "кбит/с"} {
		if !strings.Contains(log, word) {
			t.Errorf("в журнале приложения нет %q", word)
		}
	}
	t.Log("переключение из состояния и панели", ev, time.Now().UnixMilli()-ev.At)
}
