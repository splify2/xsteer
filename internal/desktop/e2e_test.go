package desktop

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/splify2/xsteer/client"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/hub"
	"github.com/splify2/xsteer/internal/appvpn"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/service"
	"github.com/splify2/xsteer/tun"
)

func echo(t *testing.T, dns bool, skip int) int {
	conn, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		var buf [4096]byte
		for {
			n, from, e := conn.ReadFrom(buf[:])
			if e != nil {
				return
			}
			if skip > 0 {
				skip--
				continue
			}
			if dns {
				if service.Question(buf[:n]) == 0 {
					continue
				}
				buf[2] |= 128
			}
			conn.WriteTo(buf[:n], from)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).Port
}

type stand struct {
	second Profile
	p      Profile
	dir    string
	device [32]byte
	ca     ed25519.PrivateKey
}

func (s stand) approve(t *testing.T, hours int) {
	s.approveIP(t, hours, "10.77.0.7/24")
}
func (s stand) approveIP(t *testing.T, hours int, addr string) {
	now := time.Now()
	chain, e := (provider.Cert{Role: provider.Device, Rights: 31, Start: uint64(now.Unix() - 60), End: uint64(now.Add(time.Duration(hours) * time.Hour).Unix()), Key: s.device}).Sign(s.ca)
	if e != nil {
		t.Fatal(e)
	}
	if e = service.Approve(s.dir, s.device, chain, addr); e != nil {
		t.Fatal(e)
	}
}

// Хаб слушает оба протокола на одном номере. Свободный порт TCP может
// уже принадлежать UDP или достаться эхо-серверу при подготовке стенда.
func reservePort(t *testing.T) (int, func()) {
	t.Helper()
	for range 32 {
		tcp, e := net.Listen("tcp", ":0")
		if e != nil {
			t.Fatal(e)
		}
		port := tcp.Addr().(*net.TCPAddr).Port
		udp, e := net.ListenPacket("udp", fmt.Sprintf(":%d", port))
		if e != nil {
			tcp.Close()
			continue
		}
		release := func() { udp.Close(); tcp.Close() }
		t.Cleanup(release)
		return port, release
	}
	t.Fatal("нет общего порта TCP и UDP")
	return 0, nil
}

func local(t *testing.T, modern bool, options ...func(*conf.Conf)) stand {
	t.Helper()
	port, release := reservePort(t)
	ep := fmt.Sprintf("127.0.0.1:%d", port)
	root, ca, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	secret := &conf.Secrets{HasPriv: true}
	rand.Read(secret.Priv[:])
	pk := conf.KeyEncodeURL(Public(secret))
	pin := conf.KeyEncodeURL([32]byte(root))
	dir := t.TempDir()
	var p Profile
	cfg := &conf.Conf{ListenPort: port, Provider: modern, Addr: 0x0a4d0001, AddrPlen: 24}
	if modern {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer test-token" {
				w.WriteHeader(403)
				return
			}
			json.NewEncoder(w).Encode(Network{pin, []Node{{ep, pk}}})
		}))
		defer srv.Close()
		p, e = Import(t.Context(), "xsboot"+strings.TrimPrefix(srv.URL, "https")+"?token=test-token", pin, srv.Client())
		if e != nil {
			t.Fatal(e)
		}
		// Внешний TLS проверяем на обоих носителях с корнем тестового стенда.
		pair := srv.TLS.Certificates[0]
		key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		cfg.TLSCertFile, cfg.TLSKeyFile = filepath.Join(dir, "server.pem"), filepath.Join(dir, "key.pem")
		if err := os.WriteFile(cfg.TLSCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfg.TLSKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600); err != nil {
			t.Fatal(err)
		}
		now := uint64(time.Now().Unix())
		cfg.ServiceDir = dir
		cfg.LosslessPort = echo(t, false, 0)
		cfg.ResolverPort = echo(t, true, 0)
		cfg.Trust.Root = [32]byte(root)
		cfg.Trust.Revoked = [][32]byte{{99}}
		cfg.Trust.Chain, e = (provider.Cert{Role: provider.Hub, Rights: 31, Start: now - 60, End: now + 86400, Key: Public(secret)}).Sign(ca)
	} else {
		p, e = Import(t.Context(), fmt.Sprintf("xs://%s@%s?ip=10.77.0.7/24&pk=%s#legacy", conf.KeyEncodeURL([32]byte{13}), ep, pk), "", nil)
	}
	if e != nil {
		t.Fatal(e)
	}
	_, sec, e := p.Open()
	if e != nil {
		t.Fatal(e)
	}
	device := Public(sec)
	sec.Wipe()
	cfg.Peers = []conf.Peer{{Pub: device, Allowed: []conf.Allowed{{Net: 0x0a4d0007, Mask: 0xffffffff, Plen: 32}}}}
	var second Profile
	if modern {
		second, e = Import(t.Context(), "xsboot://"+ep+"?pk="+pk, pin, nil)
		if e != nil {
			t.Fatal(e)
		}
		for _, profile := range []*Profile{&p, &second} {
			c, sec, err := profile.Open()
			if err != nil {
				t.Fatal(err)
			}
			c.TLSCAFile = cfg.TLSCertFile
			*profile, err = profile.save(c, sec)
			sec.Wipe()
			if err != nil {
				t.Fatal(err)
			}
		}
		_, secondSec, e := second.Open()
		if e != nil {
			t.Fatal(e)
		}
		cfg.Peers = append(cfg.Peers, conf.Peer{Pub: Public(secondSec), Allowed: []conf.Allowed{{Net: 0x0a4d0008, Mask: 0xffffffff, Plen: 32}}})
		secondSec.Wipe()
	}
	for _, option := range options {
		option(cfg)
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	ready := make(chan struct{}, 2)
	failed := make(chan string, 2)
	release()
	go func() {
		done <- hub.Run(ctx, hub.Options{Conf: cfg, Sec: secret, NoTUN: true, StreamOnly: true, StreamPort: port, Logf: func(f string, a ...any) {
			f = fmt.Sprintf(f, a...)
			if strings.HasPrefix(f, "слушаю ") {
				ready <- struct{}{}
			} else if strings.HasPrefix(f, "слушатель ") {
				failed <- f
			}
		}})
	}()
	t.Cleanup(func() {
		stop()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
	})
	count := 1
	if modern {
		count++
	}
	for range count {
		select {
		case <-ready:
		case message := <-failed:
			t.Fatal(message)
		case <-time.After(4 * time.Second):
			t.Fatal("хаб не запустился")
		}
	}
	return stand{second, p, dir, device, ca}
}

func (s stand) register(t *testing.T) Profile {
	if _, e := s.p.Enroll(t.Context()); !errors.Is(e, service.Pending) {
		t.Fatal(e)
	}
	s.approve(t, 1)
	p, e := s.p.Enroll(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	return p
}

func TestРегистрацияИПродление(t *testing.T) {
	s := local(t, true)
	p := s.register(t)
	if p.Policy.Routes != "10.77.0.0/24" {
		t.Fatal(p.Policy)
	}
	if _, e := p.Enroll(t.Context()); !errors.Is(e, service.Pending) {
		t.Fatal(e)
	}
	s.approve(t, 2)
	next, e := p.Enroll(t.Context())
	if e != nil || next.Config == p.Config {
		t.Fatal(e)
	}
	next, e = next.Revocations(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	cfg, sec, e := next.TunnelConfig()
	if e != nil {
		t.Fatal(e)
	}
	defer sec.Wipe()
	if len(cfg.Trust.Revoked) != 1 || cfg.Addr != 0x0a4d0007 || Public(sec) != s.device {
		t.Fatal("настройки после продления")
	}
	blocked, e := next.BlockLocal()
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = blocked.TunnelConfig(); e == nil {
		t.Fatal("отозванный профиль")
	}
}

func TestСтараяСсылка(t *testing.T) {
	p := local(t, false).p
	c, s, e := p.TunnelConfig()
	if e != nil {
		t.Fatal(e)
	}
	defer s.Wipe()
	if _, e = p.SetTransport("quic"); e == nil {
		t.Fatal("QUIC у старого профиля")
	}
	m, e := client.MeasureStream(t.Context(), client.Options{Conf: c, Sec: s})
	if e != nil || m.Sent != m.Received || m.UploadMbps <= 0 {
		t.Fatal(m, e)
	}
}

func TestОтзывНаХабе(t *testing.T) {
	st := local(t, true, func(c *conf.Conf) {
		c.Trust.Revoked = append(c.Trust.Revoked, c.Peers[0].Pub)
	})
	p := st.register(t)
	for _, transport := range []string{"tcp", "quic"} {
		v := Result{Transport: transport}
		if e := v.tun(t.Context(), p); e == nil || v.Received != 0 {
			t.Fatal("хаб допустил отозванный ключ", transport, v)
		}
	}
}

func TestПропускДатаграммы(t *testing.T) {
	st := local(t, true, func(c *conf.Conf) {
		c.LosslessPort = echo(t, false, 1)
	})
	p := st.register(t)
	var v Result
	if e := v.datagrams(t.Context(), p); e != nil || v.Sent != 12 || v.Received != 11 || v.LossPercent != 100.0/12 || v.RTTms <= 0 {
		t.Fatal(v, e)
	}
}

func TestВсеСлужбы(t *testing.T) {
	st := local(t, true)
	p := st.register(t)
	object := filepath.Join(t.TempDir(), "object")
	if e := os.WriteFile(object, make([]byte, 128<<10), 0600); e != nil {
		t.Fatal(e)
	}
	id, e := service.Publish(st.dir, object)
	if e != nil {
		t.Fatal(e)
	}
	r, e := p.Check(t.Context(), "hub.test", fmt.Sprintf("%x", id), nil)
	if e != nil || len(r.Results) != 6 {
		t.Fatal(e)
	}
	t.Log(r.Text())
	for _, v := range r.Results {
		if v.Status != "Готово" || v.Cipher == "" || v.Mask == 0 {
			t.Error(v)
		}
		if v.Service == "xlossless" && (v.Sent != 12 || v.Received != 12 || v.LossPercent != 0) {
			t.Error(v)
		}
		if v.Service == "xtun" && (v.Sent != 261 || v.Received != 261 || v.LossPercent != 0 || v.MTU == 0) {
			t.Error(v)
		}
		if (v.Service == "xtun" || v.Service == "xdown") && v.Mbps <= 0 {
			t.Error(v)
		}
	}
	b, e := r.JSON()
	if e != nil {
		t.Fatal(e)
	}
	_, sec, _ := p.Open()
	defer sec.Wipe()
	for _, secret := range []string{"test-token", "PrivateKey", conf.KeyEncode(sec.Priv), "hub.test"} {
		if strings.Contains(string(b)+r.Text(), secret) {
			t.Fatal("утечка в отчёте")
		}
	}
}

func TestПроксиDNS(t *testing.T) {
	p := local(t, true).register(t)
	port, release := reservePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	release()
	closeDNS, e := StartDNS(t.Context(), p, nil, addr)
	if e != nil {
		t.Fatal(e)
	}
	defer closeDNS()
	for _, proto := range []string{"udp4", "tcp4"} {
		c, e := net.Dial(proto, addr)
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		q, _ := question("example.test")
		request := q
		if proto == "tcp4" {
			request = append([]byte{0, byte(len(q))}, q...)
		}
		if _, e = c.Write(request); e != nil {
			t.Fatal(e)
		}
		reply := make([]byte, len(request))
		if _, e = io.ReadFull(c, reply); e != nil || !service.Answer(q, reply[len(request)-len(q):]) {
			t.Fatal(e)
		}
	}
}

// Устройство стенда хранит настоящие пакеты IPv4. Оба клиента идут через
// тот же диспетчер и client.Run, что и служба с Wintun.
type memoryDevice struct {
	in, out chan []byte
}

func (d *memoryDevice) Name() string { return "xsmem" }
func (d *memoryDevice) WaitRead(timeout time.Duration) (bool, error) {
	if len(d.in) == 0 {
		time.Sleep(min(timeout, 10*time.Millisecond))
	}
	return len(d.in) > 0, nil
}
func (d *memoryDevice) Read(b []byte) (int, error) {
	select {
	case p := <-d.in:
		return copy(b, p), nil
	default:
		return 0, tun.ErrAgain
	}
}
func (d *memoryDevice) Write(b []byte) (int, error) {
	select {
	case d.out <- append([]byte(nil), b...):
		return len(b), nil
	default:
		return 0, tun.ErrAgain
	}
}
func (d *memoryDevice) Flush() error { return nil }
func (d *memoryDevice) Close() error {
	panic("клиент закрыл устройство службы")
}
func (d *memoryDevice) SetMTU(int) error { return nil }

func connectDevice(t *testing.T, p Profile) (*memoryDevice, *Controller) {
	d := &memoryDevice{make(chan []byte, 1), make(chan []byte, 1)}
	ctl := NewController(func(ctx context.Context, p Profile, c *Controller) error {
		cfg, sec, e := p.TunnelConfig()
		if e != nil {
			return e
		}
		defer sec.Wipe()
		return c.runClient(ctx, cfg, sec, d, false, false, nil)
	})
	if st := ctl.Handle(t.Context(), Command{"start", &p}); !st.Active {
		t.Fatal(st)
	}
	t.Cleanup(func() { <-ctl.Stop() })
	for end := time.Now().Add(4 * time.Second); time.Now().Before(end); {
		if st := ctl.Snapshot(); st.Connected && st.MTU > 0 && st.Cipher != "" {
			return d, ctl
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal(ctl.Snapshot())
	return nil, nil
}

func TestДваКлиентаЧерезХаб(t *testing.T) {
	st := local(t, true)
	a := st.register(t)
	b := st.second
	_, s, e := b.Open()
	if e != nil {
		t.Fatal(e)
	}
	st.device = Public(s)
	s.Wipe()
	if _, e = b.Enroll(t.Context()); !errors.Is(e, service.Pending) {
		t.Fatal(e)
	}
	st.approveIP(t, 1, "10.77.0.8/24")
	b, e = b.Enroll(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	b, e = b.SetTransport("tcp")
	if e != nil {
		t.Fatal(e)
	}
	left, l := connectDevice(t, a)
	right, r := connectDevice(t, b)
	if l.Snapshot().Transport != "quic" || r.Snapshot().Transport != "tcp" {
		t.Fatal("транспорт")
	}
	for _, ctl := range []*Controller{l, r} {
		log := strings.Join(ctl.Snapshot().Log, "\n")
		if !strings.Contains(log, "ML-KEM-768") || strings.Contains(log, "PrivateKey") || strings.Contains(log, "test-token") {
			t.Fatal("журнал рукопожатия")
		}
	}
	for i, pair := range [][2]*memoryDevice{{left, right}, {right, left}} {
		packet := []byte{0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 10, 77, 0, byte(7 + i), 10, 77, 0, byte(8 - i), 1, 2, 3, 4, 0, 8, 0, 0}
		pair[0].in <- packet
		select {
		case got := <-pair[1].out:
			if len(got) != len(packet) || got[8] != 63 || !bytes.Equal(got[12:], packet[12:]) {
				t.Fatal(got)
			}
		case <-time.After(2 * time.Second):
			t.Fatal(l.Snapshot(), r.Snapshot())
		}
	}

	t.Run("NAT выбранного приложения", func(t *testing.T) {
		receive := func(d *memoryDevice) []byte {
			t.Helper()
			select {
			case b := <-d.out:
				return b
			case <-time.After(2 * time.Second):
				t.Fatal("нет пакета от хаба")
				return nil
			}
		}
		addr := netip.MustParseAddr("10.77.0.7")
		table := appvpn.NewTable(addr)
		nic := appvpn.Interface{Index: 7, Sub: 1}
		for _, proto := range []byte{appvpn.UDP, appvpn.TCP} {
			frame := make([]byte, 1200)
			copy(frame, []byte{0x45, 0, 4, 176, 0, 0, 0, 0, 64, proto, 0, 0, 192, 168, 0, 3, 10, 77, 0, 8, 0xc0, 1, 1, 0xbb, 4, 156})
			if proto == appvpn.TCP {
				frame[32] = 0x50
			}
			orig, ok := appvpn.Parse(frame)
			if !ok {
				t.Fatal("разбор исходного пакета")
			}
			table.Observe(appvpn.Event{Key: orig, PID: 42, Endpoint: 80}, appvpn.Tunnel, time.Now())
			if table.Outbound(frame, orig, nic, 0, 1400, time.Now()) != appvpn.Tunnel {
				t.Fatal("передача в xtun")
			}
			left.in <- frame
			reply := receive(right)
			sent, ok := appvpn.Parse(reply)
			if !ok || sent.Local.Addr() != addr || sent.Remote != orig.Remote {
				t.Fatal(sent)
			}
			for i := range 4 {
				reply[12+i], reply[16+i] = reply[16+i], reply[12+i]
			}
			for i := range 2 {
				reply[20+i], reply[22+i] = reply[22+i], reply[20+i]
			}
			right.in <- reply
			response := receive(left)
			got, ok := table.Inbound(response, time.Now())
			restored, parsed := appvpn.Parse(response)
			if !ok || !parsed || got != nic || restored.Local != orig.Remote || restored.Remote != orig.Local {
				t.Fatal(got, restored)
			}
		}
	})
}
