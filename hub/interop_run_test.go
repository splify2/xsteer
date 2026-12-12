//go:build !windows

package hub

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/splify2/xsteer/client"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/tun"
)

// Встраиваемый клиент как на телефоне. Два пакета в очереди чтения,
// первый возвращает хаб, второй отсеивают AllowedIPs.
type devicePair struct {
	out chan []byte
	in  [][]byte
}

func (d *devicePair) WaitRead(t time.Duration) (bool, error) {
	if len(d.in) > 0 {
		return true, nil
	}
	time.Sleep(t)
	return false, nil
}
func (d *devicePair) Read(p []byte) (int, error) {
	if len(d.in) == 0 {
		return 0, tun.ErrAgain
	}
	n := copy(p, d.in[0])
	d.in = d.in[1:]
	return n, nil
}
func (d *devicePair) Write(p []byte) (int, error) {
	select {
	case d.out <- bytes.Clone(p):
	default:
	}
	return len(p), nil
}
func (*devicePair) Flush() error     { return nil }
func (*devicePair) Name() string     { return "xsmem0" }
func (*devicePair) SetMTU(int) error { return nil }
func (*devicePair) Close() error     { return nil }

func TestInteropRun(t *testing.T) {
	bin := os.Getenv("XSTEER_C")
	if bin == "" {
		t.Skip("запускается tests/xsinterop.sh из steer")
	}
	for _, proto := range []string{"tcp", "quic"} {
		t.Run(proto, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
			defer cancel()
			h, d := identities(t, 0)
			cfg := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.77.0.2/24\nListenPort = 12345\nProviderRoot = %s\nCertificate = %x\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.77.0.1/32\n", conf.KeyEncode(h.priv), conf.KeyEncode(h.trust.Root), h.trust.Chain, conf.KeyEncode(d.pub))
			path := t.TempDir() + "/hub"
			if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(ctx, bin, "hub", proto, "0", path, "live", "-")
			cmd.Stderr = os.Stderr
			r, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if e := cmd.Start(); e != nil {
				t.Fatal(e)
			}
			var port int
			if _, err := fmt.Fscan(bufio.NewReader(r), &port); err != nil {
				t.Fatal(err)
			}
			p := interopPacket()
			p[11], p[15] = 0x33, 3
			dev := &devicePair{in: [][]byte{interopPacket(), p}, out: make(chan []byte, 1)}
			cf := &conf.Conf{Provider: true, TLSMode: "legacy", Trust: d.trust, Transport: "auto", SNI: "localhost", Peers: []conf.Peer{{Pub: h.pub, Endpoint: "127.0.0.1", EndpointPort: port}}}
			opt := client.Options{Managed: true, NoNetWatch: true, Conns: 1, Devs: []tun.Device{dev}, Conf: cf, Sec: &conf.Secrets{Priv: d.priv, HasPriv: true}}
			cctx, stop := context.WithCancel(ctx)
			defer stop()
			done := make(chan error, 1)
			go func() { done <- client.Run(cctx, opt) }()
			select {
			case b := <-dev.out:
				if !bytes.Equal(b, interopPacket()) {
					t.Fatal(b)
				}
				stop()
				<-done
			case err := <-done:
				t.Fatal("остановка клиента", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if err := cmd.Wait(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
