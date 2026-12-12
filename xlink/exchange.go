package xlink

import (
	"context"
	"net"
	"syscall"
	"time"

	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/transport"
)

const blocks = 6
const blockSize = 8000

type Dialer struct {
	Carrier    transport.Client
	Priv, Exit [32]byte
	Trust      provider.Trust
	SNI        string
	Brutal     uint64
	Control    func(string, string, syscall.RawConn) error
}

func (d Dialer) Dial(ctx context.Context, p Path) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var nc net.Conn
	var e error
	if p.Transport == 2 {
		nc, e = d.Carrier.DialQUIC(ctx, p.Addr.String(), d.Control, d.Brutal)
	} else {
		dial := net.Dialer{Control: d.Control}
		nc, e = d.Carrier.DialTCP(ctx, &dial, p.Addr.String())
	}
	if e != nil {
		return nil, e
	}
	if p.Key != d.Exit {
		stop := context.AfterFunc(ctx, func() { nc.Close() })
		s, err := noise.Connect(nc, d.Priv, p.Key, d.SNI, d.Trust, noise.Channel{Mode: noise.ProbeMode, Mask: provider.Link})
		if err == nil {
			nc.SetDeadline(time.Now().Add(4 * time.Second))
			err = OpenNamed(s, d.Exit, d.Trust.Names[d.Exit])
			s.Close()
		}
		if !stop() || err != nil {
			nc.Close()
			return nil, noise.ErrChannel
		}
		nc.SetDeadline(time.Time{})
	}
	return nc, nil
}

// Смена протокола синхронна. Первый байт нового IK отправляется только
// после ответа, поэтому он не теряется в буфере предыдущего читателя.
func Open(s *noise.Session, exit [32]byte) error {
	return OpenNamed(s, exit, "")
}
func OpenNamed(s *noise.Session, exit [32]byte, name string) error {
	if e := s.Write(RelayOp, 0, append(exit[:], name...)); e != nil {
		return e
	}
	return expect(s, ReadyOp, 0, 0)
}
func expect(s *noise.Session, op byte, id uint32, n int) error {
	f, p, e := s.Read()
	if e != nil {
		return e
	}
	if f.Op != op || f.ID != id || len(p) != n {
		return noise.ErrChannel
	}
	return nil
}
func burst(s *noise.Session, send bool) error {
	var b [blockSize]byte
	for i := uint32(0); i < blocks; i++ {
		var e error
		if send {
			e = s.Write(BurstOp, i, b[:])
		} else {
			e = expect(s, BurstOp, i, blockSize)
		}
		if e != nil {
			return e
		}
	}
	return nil
}
func ServeProbe(s *noise.Session, r Report) error {
	if e := s.Write(ReplyOp, 0, r.Encode()); e != nil {
		return e
	}
	if e := burst(s, false); e != nil {
		return e
	}
	if e := s.Write(DoneOp, 0, nil); e != nil {
		return e
	}
	if e := burst(s, true); e != nil {
		return e
	}
	return expect(s, 4, 0, 0)
}
func (d Dialer) Probe(ctx context.Context, p Path, mesh bool, r Report) (Quality, Report, error) {
	var q Quality
	var peer Report
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	nc, e := d.Dial(ctx, p)
	if e != nil {
		return q, peer, e
	}
	defer nc.Close()
	stop := context.AfterFunc(ctx, func() { nc.Close() })
	defer stop()
	mode := byte(noise.ProbeMode)
	if mesh {
		mode = noise.MeshMode
	}
	s, e := noise.Connect(nc, d.Priv, d.Exit, d.SNI, d.Trust, noise.Channel{Mode: mode, Mask: provider.Link})
	if e != nil {
		return q, peer, e
	}
	defer s.Close()
	nc.SetDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	if e = s.Write(ProbeOp, 0, r.Encode()); e != nil {
		return q, peer, e
	}
	f, b, e := s.Read()
	rtt := time.Since(start).Microseconds()
	peer, ok := Decode(b)
	if e != nil || !ok || f.Op != ReplyOp || f.ID != 0 {
		return q, peer, noise.ErrChannel
	}
	start = time.Now()
	if burst(s, true) != nil || expect(s, DoneOp, 0, 0) != nil {
		return q, peer, noise.ErrChannel
	}
	up := time.Since(start).Microseconds() - rtt
	start = time.Now()
	if burst(s, false) != nil || s.Write(4, 0, nil) != nil {
		return q, peer, noise.ErrChannel
	}
	down := time.Since(start).Microseconds()
	// Дать QUIC доставить подтверждение до CONNECTION_CLOSE.
	if p.Transport == 2 {
		nc.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, _, _ = s.Read()
	}
	q = Quality{uint32(blocks * blockSize * 8000 / max(int64(1), up, down)), uint32(max(int64(1), rtt))}
	return q, peer, nil
}

func Stats(nc net.Conn) Counters {
	if q, ok := nc.(interface {
		PathStats() (uint32, uint64, uint64)
	}); ok {
		r, s, l := q.PathStats()
		return Counters{RTT: r, Sent: s, Lost: l}
	}
	return tcpStats(nc)
}
func Limit(kbps uint32, brutal uint64) uint32 {
	if brutal >= 1024 {
		v := uint32(brutal / 125)
		if kbps == 0 || v < kbps {
			return v
		}
	}
	return kbps
}

// Полные части каталога предшествуют завершающему ответу с замерами.
const DirectoryPart = 14
const PartSize = 8000

func SendReport(b []byte, send func(byte, []byte) error) error {
	for len(b) > PartSize {
		if e := send(DirectoryPart, b[:PartSize]); e != nil {
			return e
		}
		b = b[PartSize:]
	}
	return send(ReplyOp, b)
}
