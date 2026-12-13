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
	"math/big"
	"net"
	"sync"
	"syscall"
	"time"

	quic "github.com/sagernet/quic-go"
	bbr "github.com/sagernet/sing-quic/congestion_meta2"
	brutal "github.com/sagernet/sing-quic/hysteria/congestion"
)

const alpn = "xsteer/2"

func config() *quic.Config {
	return &quic.Config{EnableDatagrams: true, MaxIncomingStreams: 1, MaxIncomingUniStreams: -1, HandshakeIdleTimeout: 4 * time.Second, MaxIdleTimeout: 30 * time.Second, MaxStreamReceiveWindow: 2 << 20, MaxConnectionReceiveWindow: 2 << 20}
}

type conn struct {
	*quic.Stream
	q      *quic.Conn
	socket net.PacketConn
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
	l   *quic.Listener
	bps uint64
}

func Listen(addr string, bps uint64) (*Listener, error) {
	return Server{}.ListenQUIC(addr, bps)
}

func (s Server) ListenQUIC(addr string, bps uint64) (*Listener, error) {
	cfg := s.cfg
	if cfg == nil {
		var err error
		cfg, err = temporaryTLS()
		if err != nil {
			return nil, err
		}
	}
	l, err := quic.ListenAddr(addr, cfg, config())
	if err != nil {
		return nil, err
	}
	return &Listener{l, bps}, nil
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
func (l *Listener) Close() error   { return l.l.Close() }

// Accept возвращает функцию ожидания первого потока. Медленный клиент
// не должен задержать приём остальных соединений на том же UDP-порту.
func (l *Listener) Accept(ctx context.Context) (func(context.Context) (net.Conn, error), error) {
	q, e := l.l.Accept(ctx)
	if e != nil {
		return nil, e
	}
	return func(ctx context.Context) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		congestion(q, l.bps)
		s, e := q.AcceptStream(ctx)
		if e != nil || s.StreamID() != 0 {
			q.CloseWithError(1, "")
			return nil, net.ErrClosed
		}
		return &conn{Stream: s, q: q}, nil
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
