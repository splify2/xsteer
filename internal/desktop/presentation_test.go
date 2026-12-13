package desktop

import (
	"errors"
	"strings"
	"testing"
	"time"

	xbootstrap "github.com/splify2/xsteer/bootstrap"
	"github.com/splify2/xsteer/invite"
)

func TestAutomaticNode(t *testing.T) {
	now := time.Now()
	p := Profile{AutoNode: true, PreferredKey: "b", Nodes: []Node{{"aa", "a"}, {"ab", "b"}, {"ac", "c"}}}
	report := Report{At: now, Results: []Result{
		{Node: "aa", Service: "xdns", Status: status(nil), RTTms: 1},
		{Node: "aa", Service: "xtun", Status: "ошибка", RTTms: 1},
		{Node: "ac", Service: "xtun", Transport: "quic", Status: status(nil), RTTms: 10},
		{Node: "ab", Service: "xtun", Transport: "tcp", Status: status(nil), RTTms: 50},
	}}
	if p.ChooseNode(report, "auto", now) != 2 || p.ChooseNode(report, "tcp", now) != 1 || p.ChooseNode(report, "auto", now.Add(time.Hour)) != 1 {
		t.Fatal("неверный выбор по отчёту")
	}
	p.AutoNode = false
	if p.ChooseNode(report, "auto", now) != 0 {
		t.Fatal("потерян ручной выбор")
	}
}
func TestLiveRates(t *testing.T) {
	a := Status{Connected: true, Received: 100, Sent: 200}
	b := Status{Connected: true, Received: 250100, Sent: 1200}
	if d, u := Rates(a, b, 2*time.Second); d != "1.0 Мбит/с" || u != "4 кбит/с" {
		t.Fatal(d, u)
	}
	for _, x := range []Status{{}, b, {Connected: true, Endpoint: "other"}} {
		if d, _ := Rates(x, a, time.Second); d != "—" {
			t.Error(d)
		}
	}
}
func TestUserMessages(t *testing.T) {
	for e, word := range map[error]string{ErrClock: "синхронизируйте", xbootstrap.ErrClock: "синхронизируйте", xbootstrap.ErrToken: "попросите", xbootstrap.ErrUnavailable: "выберите", invite.ErrLink: "ссылку", ErrPIN: "PIN", errors.New("private"): "повторите"} {
		if got := FriendlyError(e); !strings.Contains(got, word) || strings.Contains(got, "private") {
			t.Error(got)
		}
	}
}
