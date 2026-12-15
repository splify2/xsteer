package xlink

import (
	"context"
	"time"

	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
)

// CapacityOp доступен только участникам каталога в MeshMode.
// Обычная проба выбора пути остаётся короткой и двусторонней.
const CapacityOp = 15
const capacityBlocks = 4096

// MeasureUplink измеряет отдачу узла. Интервал определяет принимающая
// сторона, чтобы не считать байты из буфера отправки доставленными.
func (d Dialer) MeasureUplink(ctx context.Context, p Path) (uint32, error) {
	if p.Transport != 1 || p.Key != d.Exit {
		return 0, noise.ErrChannel
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	nc, e := d.Dial(ctx, p)
	if e != nil {
		return 0, e
	}
	defer nc.Close()
	stop := context.AfterFunc(ctx, func() { nc.Close() })
	defer stop()
	s, e := noise.Connect(nc, d.Priv, d.Exit, d.SNI, d.Trust, noise.Channel{Mode: noise.MeshMode, Mask: provider.Link})
	if e != nil {
		return 0, e
	}
	defer s.Close()
	if e = s.Write(CapacityOp, 0, nil); e != nil {
		return 0, e
	}
	if e = expect(s, ReadyOp, 0, 0); e != nil {
		return 0, e
	}
	return sendCapacity(s)
}

func sendCapacity(s *noise.Session) (uint32, error) {
	var data [blockSize]byte
	end := time.Now().Add(750 * time.Millisecond)
	var n uint32
	for n < capacityBlocks && (n < 2 || time.Now().Before(end)) {
		if e := s.Write(BurstOp, n, data[:]); e != nil {
			return 0, e
		}
		n++
	}
	if e := s.Write(DoneOp, n, nil); e != nil {
		return 0, e
	}
	f, b, e := s.Read()
	if e != nil {
		return 0, e
	}
	if f.Op != DoneOp || f.ID != n || len(b) != 4 {
		return 0, noise.ErrChannel
	}
	rate := be.Uint32(b)
	if rate == 0 || rate > noise.MaxReceiveKbps {
		return 0, noise.ErrChannel
	}
	return rate, nil
}

func ServeCapacity(s *noise.Session) error {
	if s.Channel.Mode != noise.MeshMode {
		return noise.ErrChannel
	}
	if e := s.Write(ReadyOp, 0, nil); e != nil {
		return e
	}
	start := time.Now()
	var arrived [capacityBlocks]time.Duration
	for i := uint32(0); ; i++ {
		f, b, e := s.Read()
		if e != nil {
			return e
		}
		if f.ID != i {
			return noise.ErrChannel
		}
		if f.Op == DoneOp && len(b) == 0 && i >= 2 {
			rate := capacityRate(arrived[:i])
			return s.Write(DoneOp, i, be.AppendUint32(nil, rate))
		}
		if f.Op != BurstOp || i >= capacityBlocks || len(b) != blockSize {
			return noise.ErrChannel
		}
		arrived[i] = time.Since(start)
	}
}

// Первую половину отдаём разгону TCP. Отсчёт начинается после её
// последнего блока и заканчивается после приёма всей серии.
func capacityRate(arrived []time.Duration) uint32 {
	n := len(arrived)
	dt := arrived[n-1] - arrived[n/2-1]
	return uint32(min(int64(noise.MaxReceiveKbps), int64(n-n/2)*blockSize*8000/max(1, dt.Microseconds())))
}
