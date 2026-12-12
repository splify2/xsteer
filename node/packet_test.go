package node

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/splify2/xsteer/client"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/tun"
)

// Память заменяет только устройство ОС. Хаб и оба транспорта работают на петле.
type testDevice struct{ input, output chan []byte }

func (d *testDevice) Read(p []byte) (int, error) {
	select {
	case b := <-d.input:
		return copy(p, b), nil
	default:
		return 0, tun.ErrAgain
	}
}
func (d *testDevice) WaitRead(t time.Duration) (bool, error) {
	if len(d.input) == 0 {
		time.Sleep(min(t, 5*time.Millisecond))
	}
	return len(d.input) > 0, nil
}
func (d *testDevice) Write(p []byte) (int, error) {
	select {
	case d.output <- bytes.Clone(p):
	default:
	}
	return len(p), nil
}
func (*testDevice) Name() string     { return "xsmem0" }
func (*testDevice) Close() error     { return nil }
func (*testDevice) Flush() error     { return nil }
func (*testDevice) SetMTU(int) error { return nil }

func checkPackets(t *testing.T, n *Node, profile []byte, file string) {
	t.Helper()
	bin := os.Getenv("STEER_XNODE_PACKET")
	if bin == "" {
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	c, k, e := conf.Parse(profile, conf.RoleSpoke)
	if e != nil {
		t.Fatal(e)
	}
	defer k.Wipe()
	c.Transport = "quic"
	d := &testDevice{make(chan []byte, 1), make(chan []byte, 1)}
	done := make(chan error, 1)
	go func() {
		done <- client.Run(ctx, client.Options{Managed: true, NoNetWatch: true, Conns: 1, Devs: []tun.Device{d}, Conf: c, Sec: k, Logf: func(string, ...any) {}})
	}()
	defer func() { cancel(); <-done }()
	wait(t, func() bool { n.mu.Lock(); defer n.mu.Unlock(); return n.active > 0 })
	cmd := exec.CommandContext(ctx, bin, file)
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	result := make(chan error, 1)
	go func() { result <- cmd.Wait() }()
	select {
	case e := <-result:
		t.Fatal("клиент steer завершился до обмена", e)
	case <-ctx.Done():
		t.Fatal("нет пакета от steer")
	case p := <-d.output:
		want := []byte{0x45, 0, 0, 28, 0, 0, 0, 0, 63, 17, 0x67, 0x33, 10, 77, 0, 3, 10, 77, 0, 2, 4, 0, 4, 1, 0, 8, 0, 0}
		if !bytes.Equal(p, want) {
			t.Fatal("пакет от steer изменился")
		}
		p[8], p[10], p[15], p[19] = 64, 0x66, 2, 3
		d.input <- p
	}
	if e = <-result; e != nil {
		t.Fatal("ответ xtun не доставлен", e)
	}
}
