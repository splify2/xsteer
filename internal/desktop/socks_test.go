package desktop

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestПриложение(t *testing.T) {
	server, c := net.Pipe()
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	go serveApp(t.Context(), server, func(ctx context.Context, target string) (net.Conn, error) {
		if target != "node.test:443" {
			t.Error(target)
		}
		a, b := net.Pipe()
		go func() { defer b.Close(); io.Copy(b, b) }()
		return a, nil
	})
	c.Write([]byte{5, 1, 0})
	b := make([]byte, 10)
	if _, e := io.ReadFull(c, b[:2]); e != nil || b[1] != 0 {
		t.Fatal(e)
	}
	c.Write(append(append([]byte{5, 1, 0, 3, 9}, "node.test"...), 1, 187))
	if _, e := io.ReadFull(c, b); e != nil || b[1] != 0 {
		t.Fatal(e)
	}
	c.Write([]byte("test"))
	if _, e := io.ReadFull(c, b[:4]); e != nil || string(b[:4]) != "test" {
		t.Fatal(e)
	}
}
