package desktop

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/service"
	"github.com/splify2/xsteer/transport"
)

type Control func(string, string, syscall.RawConn) error

type channel struct {
	*noise.Session
	conn      net.Conn
	transport string
	stop      func() bool
}

func (s *channel) close() {
	s.stop()
	s.conn.Close()
	s.Session.Close()
}

func (p Profile) connect(ctx context.Context, ch noise.Channel, ctl Control) (*channel, error) {
	if p.live != nil {
		if updated := p.live.Load(); updated != nil {
			p = *updated
		}
	}
	c, s, e := p.Open()
	if e != nil {
		return nil, e
	}
	defer s.Wipe()
	if !c.Provider {
		return nil, errors.New("для этой службы нужен xsteer 2")
	}
	store, e := c.OpenTrust()
	if e != nil {
		return nil, e
	}
	c.Trust, _ = store.Snapshot()
	carrier, e := transport.NewClientWithCA(c.TLSName, c.TLSCAFile, c.TLSCA)
	if e != nil {
		return nil, e
	}
	if ch.Mode == 0 {
		if _, e = c.Trust.Local(s.Priv, false, ch.Mask, uint64(time.Now().Unix())); e != nil {
			return nil, e
		}
	}
	if ch.Mode == 2 {
		rand.Read(s.Priv[:])
	}
	ep := net.JoinHostPort(c.Peers[0].Endpoint, strconv.Itoa(c.Peers[0].EndpointPort))
	var nc net.Conn
	mode := "quic"
	if c.Transport != "tcp" || ch.Mask == provider.Lossless {
		probe, cancel := context.WithTimeout(ctx, 2*time.Second)
		nc, e = carrier.DialQUIC(probe, ep, ctl, c.BrutalBPS)
		cancel()
	}
	if nc == nil && c.Transport != "quic" && ch.Mask != provider.Lossless {
		mode = "tcp"
		d := net.Dialer{Timeout: 5 * time.Second, Control: ctl}
		nc, e = carrier.DialTCP(ctx, &d, ep)
	}
	if e != nil {
		return nil, e
	}
	stop := context.AfterFunc(ctx, func() { nc.Close() })
	sess, e := noise.Connect(nc, s.Priv, c.Peers[0].Pub, c.SNI, c.Trust, ch)
	if e != nil {
		stop()
		nc.Close()
		return nil, e
	}
	deadline := time.Now().Add(2 * time.Minute)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	nc.SetDeadline(deadline)
	return &channel{sess, nc, mode, stop}, nil
}

// Enroll сохраняет ключ между попытками. Старое одобрение не означает продления.
func (p Profile) Enroll(ctx context.Context) (Profile, error) {
	c, sec, e := p.Open()
	if e != nil {
		return p, e
	}
	defer sec.Wipe()
	x, e := p.connect(ctx, noise.Channel{Mask: provider.Link, Mode: 1}, nil)
	if e != nil {
		return p, e
	}
	defer x.close()
	chain, setting, e := service.Enroll(x.Session, c.Trust, Public(sec), uint64(time.Now().Unix()))
	if e != nil {
		return p, e
	}
	if bytes.Equal(chain, c.Trust.Chain) {
		return p, service.Pending
	}
	if len(c.Trust.Chain) >= provider.Size && endOf(chain) <= endOf(c.Trust.Chain) {
		return p, errors.New("новый сертификат не продлевает срок")
	}
	a, e := netip.ParsePrefix(setting)
	if e != nil {
		return p, e
	}
	addr := a.Addr().As4()
	if p.AwaitingAddress {
		if !a.Addr().IsGlobalUnicast() || a.Bits() == 0 {
			return p, errors.New("недопустимый адрес или префикс устройства")
		}
		if !p.Policy.Full && p.Policy.Routes == "" && len(p.Policy.Apps) == 0 {
			p.Policy.Routes = a.Masked().String()
		}
		p.AwaitingAddress = false
		net := a.Masked().Addr().As4()
		c.Peers[0].Allowed = []conf.Allowed{{Net: binary.BigEndian.Uint32(net[:]), Plen: a.Bits()}}
	}
	c.Addr = binary.BigEndian.Uint32(addr[:])
	c.AddrPlen = a.Bits()
	c.Trust.Chain = chain
	return p.save(c, sec)
}

func endOf(chain []byte) uint64 { return binary.BigEndian.Uint64(chain[len(chain)-provider.Size+16:]) }

func (p Profile) Revocations(ctx context.Context) (Profile, error) {
	c, sec, e := p.Open()
	if e != nil {
		return p, e
	}
	defer sec.Wipe()
	x, e := p.connect(ctx, noise.Channel{Mask: provider.Link}, nil)
	if e != nil {
		return p, e
	}
	defer x.close()
	c.Trust.Revoked, e = service.Revocations(x.Session, c.Trust)
	if e != nil {
		return p, e
	}
	return p.save(c, sec)
}

// BlockLocal добавляет открытый ключ устройства в местные запреты.
// Для отзыва на всех узлах оператору нужна строка Revoked.
func (p Profile) BlockLocal() (Profile, error) {
	c, sec, e := p.Open()
	if e != nil {
		return p, e
	}
	defer sec.Wipe()
	key := Public(sec)
	if !c.Provider || len(c.Trust.Revoked) >= 64 {
		return p, provider.ErrCert
	}
	if !slices.Contains(c.Trust.Revoked, key) {
		c.Trust.Revoked = append(c.Trust.Revoked, key)
	}
	return p.save(c, sec)
}

func (p Profile) Download(ctx context.Context, id [32]byte, path string) error {
	return p.Down(ctx, hex.EncodeToString(id[:]), path, service.Options{})
}
func (p Profile) Down(ctx context.Context, target, path string, opt service.Options) error {
	c, k, e := p.Open()
	if e != nil {
		return e
	}
	defer k.Wipe()
	return service.Down(ctx, c, k, target, path, opt)
}

func (p Profile) TunnelConfig() (*conf.Conf, *conf.Secrets, error) {
	if p.AwaitingAddress {
		return nil, nil, errors.New("сначала дождитесь одобрения устройства")
	}
	if _, e := p.Policy.Prefixes(); e != nil {
		return nil, nil, e
	}
	c, s, e := p.Open()
	if e != nil {
		return nil, nil, e
	}
	if p.Policy.Mode != "" && !c.Provider {
		s.Wipe()
		return nil, nil, errors.New("для прозрачного режима нужен xsteer 2 с xdns. Выберите SOCKS5")
	}
	if c.Provider {
		now := uint64(time.Now().Unix())
		if _, e = c.Trust.Local(s.Priv, false, provider.Tun|provider.DNS, now); e != nil {
			defer s.Wipe()
			if _, tunErr := c.Trust.Local(s.Priv, false, provider.Tun, now); tunErr == nil {
				return nil, nil, ErrNoDNS
			}
			if chain, err := provider.ParseChain(c.Trust.Chain); err == nil {
				// Устройство выпущено позднее CA. Проверяем подпись и права
				// на начало срока только для выбора сообщения об ошибке.
				if start := chain[len(chain)-1].Start; start > now {
					if _, err := c.Trust.Local(s.Priv, false, provider.Tun|provider.DNS, start); err == nil {
						return nil, nil, ErrClock
					}
				}
			}
			return nil, nil, errors.New("проверьте срок, отзыв и права xtun и xdns у сертификата")
		}
	}
	return c, s, nil
}
