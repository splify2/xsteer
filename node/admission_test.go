package node

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/splify2/xsteer/hub"
)

func TestAdmissionPanel(t *testing.T) {
	n, e := Open(config(t), "", "")
	if e != nil {
		t.Fatal(e)
	}
	stats := hub.AdmissionStats{Limit: 48, Pending: 25, Pool: 101, Evicted: 55, Address: 102, Timeout: 103, InvalidToken: 104, Promoted: 105, Retry: 106}
	n.ObserveAdmission(stats)
	b, e := json.Marshal(heartbeat{Metrics: n.stats[n.id]})
	if e != nil {
		t.Fatal(e)
	}
	var got heartbeat
	if json.Unmarshal(b, &got) != nil || got.Metrics.Admission != stats {
		t.Fatal("счётчики в отчёте", got)
	}
	w := httptest.NewRecorder()
	n.web.render(w, true, "csrf", "", "", nil)
	for _, want := range []string{"Приём подключений", ">25 / 48<", ">101<", ">55<", ">102<", ">103<", ">104<", ">105<", ">106<", "</html>"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Error(want)
		}
	}
}
