package node

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/splify2/xsteer/internal/desktop"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/service"
)

// Два реальных xdown: первая загрузка по ручной заявке, затем BBR
// с уточнением заявки по проверенным кускам во время получения файла.
func TestXdownReceive(t *testing.T) {
	n, e := Open(config(t), "", "")
	if e != nil {
		t.Fatal(e)
	}
	start(t, n)
	g := grant()
	g.Rights |= provider.Down
	link, e := n.issue(g, "", "")
	if e != nil {
		t.Fatal(e)
	}
	p, e := desktop.Import(t.Context(), link, "", nil)
	if e != nil {
		t.Fatal(e)
	}
	p, e = p.SetTransport("quic")
	if e != nil {
		t.Fatal(e)
	}
	n.mu.Lock()
	key := n.data.Network.Devices[0].ID
	n.mu.Unlock()
	_, e = n.web.action("directory", "", &http.Request{PostForm: url.Values{"id": {n.id}, "link": {"9000"}, "port": {fmt.Sprint(n.cfg.Hub)}}})
	if e != nil {
		t.Fatal(e)
	}
	_, e = n.web.action("egress", "", &http.Request{PostForm: url.Values{"id": {key}, "kbps": {"4096"}}})
	if e != nil {
		t.Fatal(e)
	}
	file := t.TempDir() + "/object"
	if err := os.WriteFile(file, make([]byte, 2<<20), 0600); err != nil {
		t.Fatal(err)
	}
	hash, e := service.Publish(n.path("objects"), file)
	if e != nil {
		t.Fatal(e)
	}
	for _, value := range []string{"20", desktop.AutoReceive} {
		p, e = p.SetReceive(value)
		if e != nil {
			t.Fatal(e)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 18*time.Second)
		var measured uint32
		start := time.Now()
		e = p.Down(ctx, fmt.Sprintf("%x", hash), file+value, service.Options{Jobs: 2, Authenticated: true, Measured: func(v uint32) { measured = v }})
		cancel()
		if e != nil {
			t.Fatal(e)
		}
		if time.Since(start) < 3*time.Second {
			t.Fatal("не применён общий предел устройства")
		}
		n.mu.Lock()
		v := n.traffic[key].Delivery
		n.mu.Unlock()
		if v.Mode != "brutal" || v.Target == 0 || v.Target > 4096 || v.Delivered == 0 || v.Loss > 1000 {
			t.Fatal(value, v)
		}
		if value == desktop.AutoReceive {
			if measured == 0 || v.Requested != measured {
				t.Fatal("заявка после пробы", v, measured)
			}
		} else if v.Requested != 20000 || measured != 0 {
			t.Fatal("ручная скорость", v, measured)
		}
		w := httptest.NewRecorder()
		n.web.render(w, true, "test", "", "", nil)
		if !strings.Contains(w.Body.String(), fmt.Sprintf("заявка %d", v.Requested)) {
			t.Fatal("нет телеметрии в панели")
		}
	}
}
