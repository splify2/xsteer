package client

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/wire"
)

// StreamInfo содержит только открытые параметры законченного рукопожатия.
type StreamInfo struct {
	Transport, Cipher string
	MTU               int
	Channel           noise.Channel
}

func (c *Client) DefaultRouteActive() bool { return c.defaultUp.Load() }

type Measurement struct {
	StreamInfo
	RTT            time.Duration
	Sent, Received int
	UploadMbps     float64
}

// MeasureStream использует обычный путь xtun вплоть до первой записи.
// Проверка занимает слот пира, её запускают при отключённом туннеле.
func MeasureStream(ctx context.Context, opt Options) (Measurement, error) {
	var m Measurement
	if opt.Conf == nil || len(opt.Conf.Peers) != 1 || opt.Sec == nil || !opt.Sec.HasPriv || (!opt.Conf.Provider && opt.Conf.Transport == "quic") {
		return m, errors.New("нужен клиентский профиль с совместимым транспортом")
	}
	if opt.Conf.Provider {
		if _, err := opt.Conf.Trust.Local(opt.Sec.Priv, false, provider.Tun, uint64(time.Now().Unix())); err != nil {
			return m, err
		}
	}
	p := opt.Conf.Peers[0]
	if opt.Logf == nil {
		opt.Logf = func(string, ...any) {}
	}
	c := &Client{opt: opt, probe: &m, dialControl: opt.DialControl, hub: hubInfo{pub: p.Pub, port: p.EndpointPort, str: fmt.Sprintf("%s:%d", p.Endpoint, p.EndpointPort)}}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	err := c.streamSession(ctx, 0, nil)
	return m, err
}

// Хаб подтверждает размер каждой пробы. Считаем только подтверждённые
// байты вверх. Потери ответов в потоке не равны потерям пакетов в сети.
func (m *Measurement) measure(s *wire.Stream, tx, rx *noise.Keys) error {
	row := make([]byte, wire.HdrRoom+wire.MTUDefault+wire.Tag)
	send := func(n int) error {
		if _, ok := wire.ProbeBuild(row[wire.HdrRoom:], n); !ok {
			return wire.ErrChannel
		}
		if err := tx.WriteTun(s, row, n); err != nil {
			return err
		}
		m.Sent++
		return nil
	}
	receive := func(n int) error {
		for {
			b, h, off, err := s.ReadRecord()
			if err != nil {
				return err
			}
			p, err := rx.Open(b, h, off)
			if err != nil {
				return err
			}
			p, err = s.TunPayload(p)
			if err != nil {
				return err
			}
			if wire.PackSize(p) == n {
				m.Received++
				return nil
			}
		}
	}
	start := time.Now()
	for i := range 5 {
		if err := send(64 + i); err != nil {
			return err
		}
		if err := receive(64 + i); err != nil {
			return err
		}
	}
	m.RTT = time.Since(start) / 5
	size := min(m.MTU, 1200)
	start = time.Now()
	for range 8 {
		for range 32 {
			if err := send(size); err != nil {
				return err
			}
		}
		for range 32 {
			if err := receive(size); err != nil {
				return err
			}
		}
	}
	m.UploadMbps = float64(8*32*size*8) / time.Since(start).Seconds() / 1e6
	return nil
}
