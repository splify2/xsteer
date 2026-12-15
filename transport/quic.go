// Package transport переносит записи xsteer через TCP или QUIC.
// Удостоверение узла обязательно выполняет вложенное рукопожатие IK.
package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	quic "github.com/sagernet/quic-go"
	cc "github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
	bbr "github.com/sagernet/sing-quic/congestion_meta2"
	brutal "github.com/sagernet/sing-quic/hysteria/congestion"
)

const alpn = "xsteer/2"

func config() *quic.Config {
	// При 1 Гбит/с и RTT 26 мс в пути до 3,25 МБ. Оставляем запас
	// для обновления кредита без увеличения начального окна.
	return &quic.Config{
		EnableDatagrams: true, MaxIncomingStreams: 1, MaxIncomingUniStreams: -1,
		HandshakeIdleTimeout: 4 * time.Second, MaxIdleTimeout: 30 * time.Second,
		MaxStreamReceiveWindow: 8 << 20, MaxConnectionReceiveWindow: 8 << 20,
	}
}

type conn struct {
	*quic.Stream
	q      *quic.Conn
	socket net.PacketConn
	acked  atomic.Uint64
	once   sync.Once
}

func (c *conn) ConnectionState() tls.ConnectionState { return c.q.ConnectionState().TLS }
func (c *conn) LocalAddr() net.Addr                  { return c.q.LocalAddr() }
func (c *conn) RemoteAddr() net.Addr                 { return c.q.RemoteAddr() }
func (c *conn) Close() error {
	c.once.Do(func() {
		c.q.CloseWithError(0, "")
		if c.socket != nil {
			c.socket.Close()
		}
	})
	return nil
}

func congestion(q *quic.Conn, bps uint64) {
	if bps != 0 {
		q.SetCongestionControl(brutal.NewBrutalSender(bps, q.InitialPacketSize(), false, nil))
	} else {
		q.SetCongestionControl(bbr.NewBbrSenderWithProfile(q.InitialPacketSize(), bbr.ProfileStandard))
	}
}

func Dial(ctx context.Context, addr string, control func(string, string, syscall.RawConn) error, bps uint64) (net.Conn, error) {
	return Client{}.DialQUIC(ctx, addr, control, bps)
}

func (c Client) DialQUIC(ctx context.Context, addr string, control func(string, string, syscall.RawConn) error, bps uint64) (net.Conn, error) {
	a, e := net.ResolveUDPAddr("udp4", addr)
	if e != nil {
		return nil, e
	}
	lc := net.ListenConfig{Control: control}
	socket, e := lc.ListenPacket(ctx, "udp4", "0.0.0.0:0")
	if e != nil {
		return nil, e
	}
	cfg := c.cfg
	if cfg == nil {
		// Только старый профиль без TLSName: сертификат временный,
		// закреплённые ключ хаба и корень проверяет сам xsteer.
		cfg = &tls.Config{NextProtos: []string{alpn}, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}
	}
	q, e := quic.Dial(ctx, socket, a, cfg, config())
	if e != nil {
		socket.Close()
		return nil, e
	}
	congestion(q, bps)
	s, e := q.OpenStreamSync(ctx)
	if e != nil {
		q.CloseWithError(1, "")
		socket.Close()
		return nil, e
	}
	return &conn{Stream: s, q: q, socket: socket}, nil
}

type Listener struct {
	l interface {
		Accept(context.Context) (*quic.Conn, error)
		Close() error
		Addr() net.Addr
	}
	transport *quic.Transport
}

func Listen(addr string, bps uint64) (*Listener, error) {
	return Server{}.ListenQUIC(addr, bps)
}

// Старый аргумент оставлен для совместимости. На сервере всегда начинаем
// с BBR. Изменить скорость можно только для принятого соединения.
func (s Server) ListenQUIC(addr string, _ uint64) (*Listener, error) {
	cfg, err := s.quicTLS()
	if err != nil {
		return nil, err
	}
	l, err := quic.ListenAddr(addr, cfg, config())
	if err != nil {
		return nil, err
	}
	return &Listener{l: l}, nil
}

// ListenAdmitted вызывает start перед выделением состояния TLS, уже
// после Retry. Контекст живёт до закрытия QUIC, включая ошибку TLS.
func (s Server) ListenAdmitted(addr string, loaded func() bool, start func(context.Context, net.Addr) (context.Context, error)) (*Listener, error) {
	cfg, err := s.quicTLS()
	if err != nil {
		return nil, err
	}
	socket, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, err
	}
	tr := &quic.Transport{
		Conn:                socket,
		VerifySourceAddress: func(net.Addr) bool { return loaded() },
		ConnContext: func(ctx context.Context, info *quic.ClientInfo) (context.Context, error) {
			return start(ctx, info.RemoteAddr)
		},
	}
	// В этой версии quic-go абсолютный предел равен двум idle timeout.
	// Ограничиваем и те Initial, после которых ещё нет quic.Conn у хаба.
	c := config()
	c.HandshakeIdleTimeout = 2 * time.Second
	l, err := tr.ListenEarly(cfg, c)
	if err != nil {
		tr.Close()
		socket.Close()
		return nil, err
	}
	return &Listener{l: l, transport: tr}, nil
}

func (s Server) quicTLS() (*tls.Config, error) {
	if s.cfg != nil {
		return s.cfg, nil
	}
	return temporaryTLS()
}

func temporaryTLS() (*tls.Config, error) {
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return nil, e
	}
	t := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if e != nil {
		return nil, e
	}
	return &tls.Config{NextProtos: []string{alpn}, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, nil
}

func (l *Listener) Addr() net.Addr { return l.l.Addr() }
func (l *Listener) Close() error {
	err := l.l.Close()
	if tr := l.transport; tr != nil {
		err = errors.Join(err, tr.Close(), tr.Conn.Close())
	}
	return err
}

// Pending позволяет хабу вытеснить соединение во время TLS.
// До HandshakeComplete ни один байт приложения не обрабатывается.
type Pending struct{ q *quic.Conn }

func (l *Listener) AcceptPending(ctx context.Context) (*Pending, error) {
	q, e := l.l.Accept(ctx)
	if e != nil {
		return nil, e
	}
	return &Pending{q}, nil
}

func (p *Pending) Context() context.Context { return p.q.Context() }
func (p *Pending) Close()                   { p.q.CloseWithError(1, "") }
func (p *Pending) Stream(ctx context.Context) (net.Conn, error) {
	q := p.q
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-q.Context().Done():
		return nil, net.ErrClosed
	case <-q.HandshakeComplete():
	}
	s, e := q.AcceptStream(ctx)
	if e != nil {
		return nil, e
	}
	if s.StreamID() != 0 {
		return nil, net.ErrClosed
	}
	c := &conn{Stream: s, q: q}
	c.setDownlink(0)
	return c, nil
}

// Accept возвращает функцию ожидания первого потока. Медленный клиент
// не должен задержать приём остальных соединений на том же UDP-порту.
func (l *Listener) Accept(ctx context.Context) (func(context.Context) (net.Conn, error), error) {
	p, e := l.AcceptPending(ctx)
	if e != nil {
		return nil, e
	}
	return func(ctx context.Context) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		nc, e := p.Stream(ctx)
		if e != nil {
			p.Close()
		}
		return nc, e
	}, nil
}

func (c *conn) SendDatagram(p []byte) error                         { return c.q.SendDatagram(p) }
func (c *conn) ReceiveDatagram(ctx context.Context) ([]byte, error) { return c.q.ReceiveDatagram(ctx) }

func (c *conn) SupportsDatagrams() bool {
	d := c.q.ConnectionState().SupportsDatagrams
	return d.Local && d.Remote
}

// Метрики снимаются через атомарный снимок quic-go, без доступа к внутреннему состоянию BBR.
func (c *conn) PathStats() (uint32, uint64, uint64) {
	s := c.q.ConnectionStats()
	return uint32(s.SmoothedRTT.Microseconds()), s.PacketsSent, s.PacketsLost
}

// Счётчик подтверждений живёт дольше одного контроллера. BytesSent включает
// ретрансляции и пакеты в пути, его нельзя выдавать за доставленные байты.
type countedSender struct {
	cc.CongestionControlEx
	acked *atomic.Uint64
}

func (s *countedSender) OnPacketAcked(n cc.PacketNumber, bytes, prior cc.ByteCount, at monotime.Time) {
	s.acked.Add(uint64(bytes))
	s.CongestionControlEx.OnPacketAcked(n, bytes, prior, at)
}

func (c *conn) AckedBytes() uint64 { return c.acked.Load() }

// На коротком пути окно Brutal (2 * BDP) может стать меньше одного
// пакета. Оставляем место для второго пакета до отложенного ACK.
// Темп по-прежнему ограничивает pacer из sing-quic.
type downBrutal struct {
	*brutal.BrutalSender
}

func (b downBrutal) GetCongestionWindow() cc.ByteCount {
	return max(2*1500, b.BrutalSender.GetCongestionWindow())
}

func (b downBrutal) CanSend(inFlight cc.ByteCount) bool {
	return inFlight < b.GetCongestionWindow()
}

func (c *conn) setDownlink(kbps uint32) string {
	var sender cc.CongestionControlEx
	mode := "bbr"
	if kbps > 0 {
		sender = downBrutal{brutal.NewBrutalSender(uint64(kbps)*125, c.q.InitialPacketSize(), false, nil)}
		mode = "brutal"
	} else {
		sender = bbr.NewBbrSenderWithProfile(c.q.InitialPacketSize(), bbr.ProfileStandard)
	}
	c.q.SetCongestionControl(&countedSender{sender, &c.acked})
	return mode
}

// Downlink меняет алгоритм отправителя ровно одного соединения.
func Downlink(nc net.Conn, kbps uint32) string {
	if c, ok := nc.(*conn); ok {
		return c.setDownlink(kbps)
	}
	return tcpDownlink(nc, kbps)
}
