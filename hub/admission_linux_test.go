package hub

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/gob"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"slices"
	"sync"
	"testing"
	"time"

	quic "github.com/sagernet/quic-go"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/transport"
	"golang.org/x/sys/unix"
)

// Стенд работает только на loopback. У хаба отдельный процесс, поэтому
// getrusage не учитывает подписи и работу сетевого стека клиентов.
const admissionRounds = 24

type labPeer struct {
	Priv  [32]byte
	Chain []byte
}

type labClients struct {
	Hub, Root [32]byte
	DER       []byte
	TCP, QUIC string
	Devices   []labPeer
	carrier   transport.Client
	sample    func() labSample
}

type labSample struct {
	CPU   time.Duration
	Stats AdmissionStats
}

type labPolicy struct {
	Policy
	trust provider.Trust
	slots map[[32]byte]int
}

func (p labPolicy) Lookup(key [32]byte, initial bool) (int, provider.Trust, uint16) {
	if i, ok := p.slots[key]; ok && !initial {
		return i, p.trust, provider.Tun
	}
	return -1, p.trust, 0
}

func (labPolicy) Track(int) func() { return func() {} }

func labCheck(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestAdmissionHub(t *testing.T) {
	if os.Getenv("XSTEER_ADMISSION_CHILD") != "1" {
		t.Skip("дочерний процесс стенда")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var c labClients
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	labCheck(t, err)
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"}, IsCA: true, BasicConstraintsValid: true, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	c.DER, err = x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	labCheck(t, err)
	get := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return &tls.Certificate{Certificate: [][]byte{c.DER}, PrivateKey: key}, nil
	}
	root, sk, err := ed25519.GenerateKey(rand.Reader)
	labCheck(t, err)
	c.Root = [32]byte(root)
	mid, mk, err := ed25519.GenerateKey(rand.Reader)
	labCheck(t, err)
	sign := func(role byte, pub [32]byte, k ed25519.PrivateKey) []byte {
		b, e := (provider.Cert{Role: role, Key: pub, Rights: provider.Tun, End: uint64(now.Unix() + 600)}).Sign(k)
		labCheck(t, e)
		return b
	}
	prefix := sign(provider.Intermediate, [32]byte(mid), sk)
	makePeer := func(role byte) ([32]byte, labPeer) {
		k, e := ecdh.X25519().GenerateKey(rand.Reader)
		labCheck(t, e)
		pub := [32]byte(k.PublicKey().Bytes())
		return pub, labPeer{[32]byte(k.Bytes()), append(slices.Clone(prefix), sign(role, pub, mk)...)}
	}
	pub, server := makePeer(provider.Hub)
	c.Hub = pub
	pol := labPolicy{trust: provider.Trust{Root: c.Root, Chain: server.Chain}, slots: make(map[[32]byte]int)}
	cfg := &conf.Conf{Provider: true, GetCertificate: get, Trust: pol.trust}
	count := 2 + 2*admissionRounds
	if os.Getenv("XSTEER_ADMISSION_BENCH") == "1" {
		count = 320
	}
	for i := range count {
		pub, peer := makePeer(provider.Device)
		pol.slots[pub] = i
		cfg.Peers = append(cfg.Peers, conf.Peer{Pub: pub})
		c.Devices = append(c.Devices, peer)
	}
	h := &Hub{
		opt:     Options{Conf: cfg, Sec: &conf.Secrets{Priv: server.Priv, HasPriv: true}, Policy: pol, Logf: func(string, ...any) {}},
		carrier: transport.ManagedServer(get),
		extra:   make([]sessionRow, len(cfg.Peers)-conf.PeersMax),
	}
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	labCheck(t, err)
	udp, err := h.listenQUIC("127.0.0.1:0")
	labCheck(t, err)
	c.TCP, c.QUIC = tcp.Addr().String(), udp.Addr().String()
	h.wg.Go(func() { h.streamServe(ctx, h.carrier.WrapTCP(tcp)) })
	h.wg.Go(func() { h.quicServe(ctx, udp) })
	out := gob.NewEncoder(os.Stdout)
	labCheck(t, out.Encode(c))
	var b [1]byte
	for {
		if _, err := os.Stdin.Read(b[:]); err != nil {
			break
		}
		var ru unix.Rusage
		labCheck(t, unix.Getrusage(unix.RUSAGE_SELF, &ru))
		labCheck(t, out.Encode(labSample{time.Duration(ru.Utime.Nano() + ru.Stime.Nano()), h.pool().snapshot()}))
	}
	cancel()
	h.wg.Wait()
}

func startLab(t testing.TB) *labClients {
	cmd := exec.Command(os.Args[0], "-test.run=^TestAdmissionHub$")
	cmd.Env = append(os.Environ(), "XSTEER_ADMISSION_CHILD=1", "GOMAXPROCS=1")
	if _, ok := t.(*testing.B); ok {
		cmd.Env = append(cmd.Env, "XSTEER_ADMISSION_BENCH=1")
	}
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	labCheck(t, err)
	in, err := cmd.StdinPipe()
	labCheck(t, err)
	labCheck(t, cmd.Start())
	t.Cleanup(func() { in.Close(); labCheck(t, cmd.Wait()) })
	dec := gob.NewDecoder(out)
	c := new(labClients)
	labCheck(t, dec.Decode(c))
	c.carrier, err = transport.NewClientWithCA("localhost", "", c.DER)
	labCheck(t, err)
	c.sample = func() labSample {
		_, err := in.Write([]byte{1})
		labCheck(t, err)
		var s labSample
		labCheck(t, dec.Decode(&s))
		return s
	}
	return c
}

func (c *labClients) connect(ctx context.Context, i int, udp bool, local net.IP) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var nc net.Conn
	var err error
	if udp {
		nc, err = c.carrier.DialQUIC(ctx, c.QUIC, nil, 0)
	} else {
		nc, err = c.carrier.DialTCP(ctx, &net.Dialer{LocalAddr: &net.TCPAddr{IP: local}}, c.TCP)
	}
	if err != nil {
		return err
	}
	defer nc.Close()
	stop := context.AfterFunc(ctx, func() { nc.Close() })
	defer stop()
	d := c.Devices[i]
	sess, err := noise.Connect(nc, d.Priv, c.Hub, "localhost", provider.Trust{Root: c.Root, Chain: d.Chain}, noise.Channel{Mask: provider.Tun})
	if err == nil {
		sess.Close()
	}
	return err
}

// Половина останавливается в TLS, половина не открывает поток после TLS.
func (c *labClients) incomplete(t *testing.T, ctx context.Context, i int) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 2, byte(i%8+1))})
	if err != nil {
		t.Error(err)
		return
	}
	defer socket.Close()
	dst, _ := net.ResolveUDPAddr("udp4", c.QUIC)
	roots := x509.NewCertPool()
	cert, _ := x509.ParseCertificate(c.DER)
	roots.AddCert(cert)
	cfg := &tls.Config{ServerName: "localhost", RootCAs: roots, NextProtos: []string{"xsteer/2"}}
	if i%2 == 0 {
		cfg.VerifyConnection = func(tls.ConnectionState) error { <-ctx.Done(); return ctx.Err() }
	}
	q, err := quic.Dial(ctx, socket, dst, cfg, nil)
	if err == nil {
		<-ctx.Done()
		q.CloseWithError(0, "")
	}
}

func TestAdmissionLoad(t *testing.T) {
	if os.Getenv("XSTEER_ADMISSION_LAB") != "1" {
		t.Skip("локальный стенд")
	}
	for _, sources := range []int{0, 1, 24} {
		t.Run(fmt.Sprintf("sources=%d", sources), func(t *testing.T) {
			c := startLab(t)
			ctx, cancel := context.WithCancel(t.Context())
			var bg sync.WaitGroup
			defer func() { cancel(); bg.Wait() }()
			for i := range 2 {
				labCheck(t, c.connect(ctx, i, i == 1, nil))
			}
			start := c.sample()
			at := time.Now()
			if sources != 0 {
				for i := range 96 {
					d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 1, byte(i%sources+1))}}
					conn, err := d.DialContext(ctx, "tcp4", c.TCP)
					labCheck(t, err)
					defer conn.Close()
				}
				bg.Go(func() {
					tick := time.NewTicker(50 * time.Millisecond)
					defer tick.Stop()
					for i := 0; ; i++ {
						select {
						case <-ctx.Done():
							return
						case <-tick.C:
							bg.Go(func() { c.incomplete(t, ctx, i) })
						}
					}
				})
			}
			time.Sleep(150 * time.Millisecond)
			var samples [4][]time.Duration
			var peak int
			for r := range admissionRounds {
				var wg sync.WaitGroup
				for j, id := range []int{0, 1, 2 + 2*r, 3 + 2*r} {
					wg.Go(func() {
						before := time.Now()
						if c.connect(ctx, id, j%2 == 1, nil) == nil {
							samples[j] = append(samples[j], time.Since(before))
						}
					})
				}
				wg.Wait()
				peak = max(peak, c.sample().Stats.Pending)
				time.Sleep(time.Until(at.Add(150*time.Millisecond + time.Duration(r+1)*100*time.Millisecond)))
			}
			end := c.sample()
			t.Logf("stats=%+v", end.Stats)
			if sources == 0 && end.Stats.Retry != 0 {
				t.Error("Retry при свободном пуле")
			}
			if sources == 24 && (end.Stats.Retry == 0 || end.Stats.Promoted == 0 || end.Stats.Evicted == 0) {
				t.Error("стенд не проверил Retry, приоритет и вытеснение")
			}
			t.Logf("peak=%d CPU=%.2f%%", peak, 100*float64(end.CPU-start.CPU)/float64(time.Since(at)))
			for j, name := range []string{"TCP-re", "QUIC-re", "TCP-new", "QUIC-new"} {
				s := samples[j]
				slices.Sort(s)
				t.Logf("%s %d/%d", name, len(s), admissionRounds)
				if len(s) != admissionRounds {
					t.Errorf("%s: потеряно подключений %d", name, admissionRounds-len(s))
				}
				if len(s) > 0 {
					t.Logf("p50=%v p95=%v", s[(len(s)-1)/2], s[(95*len(s)-1)/100])
				}
			}
		})
	}
}

func BenchmarkAdmissionTLS(b *testing.B) {
	b.Run("New", func(b *testing.B) { benchmarkAdmission(b, false) })
	b.Run("Reconnect", func(b *testing.B) { benchmarkAdmission(b, true) })
}

func benchmarkAdmission(b *testing.B, reconnect bool) {
	c := startLab(b)
	labCheck(b, c.connect(b.Context(), 0, false, nil))
	before := c.sample()
	b.ResetTimer()
	for i := range b.N {
		if reconnect {
			labCheck(b, c.connect(b.Context(), 0, false, nil))
		} else {
			// Цикл длиннее кэша клиента. У каждого нового входа свой ключ
			// и адрес, стоимость создания удостоверений в замер не входит.
			id := i%(len(c.Devices)-1) + 1
			labCheck(b, c.connect(b.Context(), id, false, net.IPv4(127, 0, 3+byte(id/254), byte(id%254+1))))
		}
	}
	b.StopTimer()
	end := c.sample()
	if end.Stats.InvalidToken != 0 {
		b.Fatal("неверный жетон", end.Stats)
	}
	b.ReportMetric(float64(end.CPU-before.CPU)/float64(b.N)/1e3, "hub-us/op")
}

// Жетон с TCP подходит для QUIC. После смены адреса первый вход
// проходит на общих основаниях и выдаёт новый жетон.
func TestAdmissionMove(t *testing.T) {
	c := startLab(t)
	ctx := t.Context()
	labCheck(t, c.connect(ctx, 0, false, nil))
	for i := range 28 {
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 1, byte(i/4+1))}}
		nc, e := d.DialContext(ctx, "tcp4", c.TCP)
		labCheck(t, e)
		defer nc.Close()
	}
	for until := time.Now().Add(time.Second); ; {
		s := c.sample().Stats
		if s.Pending*2 > s.Limit {
			break
		}
		if time.Now().After(until) {
			t.Fatal("не достигнут порог нагрузки", s)
		}
		time.Sleep(time.Millisecond)
	}
	labCheck(t, c.connect(ctx, 0, true, nil))
	if s := c.sample().Stats; s.InvalidToken != 0 || s.Promoted != 1 || s.Retry == 0 {
		t.Fatal("жетон TCP на QUIC", s)
	}
	next := net.IPv4(127, 0, 2, 1)
	labCheck(t, c.connect(ctx, 0, false, next))
	if s := c.sample().Stats; s.InvalidToken != 1 || s.Promoted != 1 {
		t.Fatal("смена адреса", s)
	}
	labCheck(t, c.connect(ctx, 0, false, next))
	if s := c.sample().Stats; s.InvalidToken != 1 || s.Promoted != 2 {
		t.Fatal("обновлённый жетон", s)
	}
}
