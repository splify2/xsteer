package node

import (
	"bytes"
	"context"
	"testing"

	"github.com/skip2/go-qrcode"
	"github.com/splify2/xsteer/internal/desktop"
	"github.com/splify2/xsteer/invite"
	"github.com/splify2/xsteer/provider"
)

func TestImportDesktop(t *testing.T) {
	a, e := Open(config(t), "", "")
	if e != nil {
		t.Fatal(e)
	}
	start(t, a)
	g := grant()
	for _, pin := range []string{"", "85461351"} {
		link, e := a.issue(g, pin, "")
		if e != nil {
			t.Fatal(e)
		}
		image, e := qrcode.Encode(link, qrcode.Medium, -6)
		if e != nil {
			t.Fatal(e)
		}
		text, e := desktop.ReadImport(bytes.NewReader(image))
		if e != nil || text != link {
			t.Fatal("чтение QR", e)
		}
		p, e := desktop.ImportWithPIN(context.Background(), text, "", pin, nil)
		if e != nil || len(p.Nodes) != 1 || p.AwaitingAddress || p.Name != g.Label || dial([]byte(p.Config), provider.Link) != nil {
			t.Fatal("приём bootstrap", e)
		}
		move, e := invite.Seal(invite.Device, []byte(p.Config), pin)
		if e != nil {
			t.Fatal(e)
		}
		qr, e := qrcode.Encode(move, qrcode.Low, -6)
		if e != nil {
			t.Fatal(e)
		}
		text, e = desktop.ReadImport(bytes.NewReader(qr))
		if e != nil || text != move {
			t.Fatal("QR переноса", e)
		}
		p, e = desktop.ImportWithPIN(context.Background(), text, "", pin, nil)
		if e != nil || dial([]byte(p.Config), provider.Tun) != nil {
			t.Fatal("перенос", e)
		}
	}
	g.Role = "request"
	link, e := a.issue(g, "", "")
	if e != nil {
		t.Fatal(e)
	}
	p, e := desktop.Import(context.Background(), link, "", nil)
	if e != nil || !p.AwaitingAddress || len(p.Config) == 0 {
		t.Fatal("заявка", e)
	}
}
