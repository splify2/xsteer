//go:build xtunbench

package hub

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/splify2/xsteer/client"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/tun"
	"github.com/splify2/xsteer/wire"
)

// Один HTTP-поток. Считаем скачки SEQ вперёд до входа в gVisor.
// Они включают перестановки. SACK считаем на выходе стека.
type liveTun struct {
	*benchTun
	mu                     sync.Mutex
	port                   uint16
	next                   uint32
	gaps, back, sack, data int
}

func (d *liveTun) Read(p []byte) (int, error) {
	n, err := d.benchTun.Read(p)
	if n >= 40 && p[0] == 0x45 && p[9] == 6 {
		th := header.TCP(p[20:n])
		d.mu.Lock()
		if th.Flags()&header.TCPFlagSyn != 0 {
			d.port = th.SourcePort()
		}
		if th.SourcePort() == d.port && len(header.ParseTCPOptions(th.Options()).SACKBlocks) > 0 {
			d.sack++
		}
		d.mu.Unlock()
	}
	return n, err
}

func (d *liveTun) Write(p []byte) (int, error) {
	if len(p) >= 40 && p[0] == 0x45 && p[9] == 6 {
		th := header.TCP(p[20:])
		d.mu.Lock()
		if th.DestinationPort() == d.port {
			seq := th.SequenceNumber()
			if th.Flags()&header.TCPFlagSyn != 0 {
				d.next = seq + 1
			}
			if n := len(th) - int(th.DataOffset()); n > 0 {
				d.data++
				if diff := int32(seq - d.next); diff > 0 {
					d.gaps++
				} else if diff < 0 {
					d.back++
				}
				if end := seq + uint32(n); int32(end-d.next) > 0 {
					d.next = end
				}
			}
		}
		d.mu.Unlock()
	}
	return d.benchTun.Write(p)
}

// TestLiveDownload требует явного XS_LIVE_URL и закреплённого IPv4.
// Целевой IP общий для прямого GET и туннеля. Профиль только читается.
func TestLiveDownload(t *testing.T) {
	url := os.Getenv("XS_LIVE_URL")
	if url == "" {
		t.Skip("нет XS_LIVE_URL")
	}
	ip, err := netip.ParseAddr(os.Getenv("XS_LIVE_IP"))
	if err != nil || !ip.Is4() {
		t.Fatal("нужен XS_LIVE_IP (IPv4)")
	}
	mode := os.Getenv("XS_MODE")
	ctx, cancel := context.WithTimeout(t.Context(), 26*time.Second)
	defer cancel()
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), port))
	}
	if mode != "direct" {
		cc := benchInt(t, "XS_CONNS", 1)
		if cc < 1 || cc > wire.ConnsMax || mode != "quic" && mode != "tcp" && mode != "auto" {
			t.Fatal("проверьте XS_MODE и XS_CONNS")
		}
		cfg, sec, _, err := conf.LoadAny(os.Getenv("XS_LIVE_PROFILE"), conf.RoleSpoke)
		if err != nil {
			t.Fatal("не удалось загрузить XS_LIVE_PROFILE")
		}
		defer sec.Wipe()
		if !cfg.Provider {
			t.Fatal("требуется xsteer 2")
		}
		cfg.Transport = mode
		cfg.ReceiveKbps = uint32(benchInt(t, "XS_RATE", int(cfg.ReceiveKbps)))
		mtu := wire.MTUDefault
		if cfg.MTU > 0 {
			mtu = min(mtu, cfg.MTU)
		}
		var local [4]byte
		binary.BigEndian.PutUint32(local[:], cfg.Addr)
		stack, dev := newBenchStack(t, ctx, local, uint32(mtu), 8<<20, false, nil)
		d := &liveTun{benchTun: dev}
		ready := make(chan *client.Client, 1)
		done := make(chan error, 1)
		go func() {
			done <- client.Run(ctx, client.Options{
				AESPreferred: true, Managed: true, NoNetWatch: true, FixedEndpoint: true, Devs: []tun.Device{d},
				Conf: cfg, Sec: sec, Conns: cc, Logf: func(string, ...any) {}, Ready: func(c *client.Client) { ready <- c },
			})
		}()
		var user *client.Client
		select {
		case user = <-ready:
		case <-done:
			t.Fatal("ошибка запуска клиента")
		}
		defer func() { cancel(); <-done }()
		deadline := time.Now().Add(5 * time.Second)
		for user.StateNow().Conns < cc {
			if time.Now().After(deadline) {
				t.Fatal("не все пути готовы")
			}
			time.Sleep(20 * time.Millisecond)
		}
		defer func() {
			st := user.StateNow()
			d.mu.Lock()
			fmt.Printf("paths=%d drops=%d inner_data=%d gaps=%d backwards=%d sack=%d checksum_errors=%d\n", st.Conns, st.Dropped, d.data, d.gaps, d.back, d.sack, stack.Stats().TCP.ChecksumErrors.Value())
			d.mu.Unlock()
			for _, p := range st.Paths {
				fmt.Printf("path=%d rtt_us=%d delivery=%+v bottleneck=%d\n", p.Connection, p.Local.RTT, p.Local.Delivery, p.Local.Bottleneck)
			}
		}()
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			n, err := strconv.ParseUint(port, 10, 16)
			if err != nil {
				return nil, err
			}
			return gonet.DialContextTCP(ctx, stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ip.As4()), Port: uint16(n)}, ipv4.ProtocolNumber)
		}
	}
	tr := &http.Transport{DialContext: dial, DisableCompression: true, DisableKeepAlives: true}
	measure, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	req, err := http.NewRequestWithContext(measure, "GET", url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.Status)
	}
	start := time.Now()
	n, err := io.Copy(io.Discard, resp.Body)
	dur := time.Since(start)
	if n == 0 || err != nil && measure.Err() != context.DeadlineExceeded {
		t.Fatal("загрузка", n, err)
	}
	fmt.Printf("RESULT %.2f Mbps %d bytes time=%.3f complete=%t\n", float64(n)*8/dur.Seconds()/1e6, n, dur.Seconds(), err == nil)
}
