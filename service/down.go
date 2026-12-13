package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/transport"
	"github.com/splify2/xsteer/xlink"
)

type Source func(context.Context) (*Transfer, error)
type Transfer struct {
	*noise.Session
	Conn net.Conn
	stop func() bool
}

func (t *Transfer) close() {
	if t.stop != nil {
		t.stop()
	}
	t.Conn.Close()
	t.Session.Close()
}
func (t *Transfer) finish() {
	t.Conn.SetDeadline(time.Now().Add(time.Second))
	_ = finish(t.Session, 0)
}

// Direct проверяет ключ хаба даже при гостевом запросе. У каждой
// гостевой сессии своя пара IK, никак не связанная с ключом устройства.
func Direct(d xlink.Dialer, p xlink.Path, private bool) Source {
	return func(ctx context.Context) (*Transfer, error) {
		nc, e := d.Dial(ctx, p)
		if e != nil {
			return nil, e
		}
		stop := context.AfterFunc(ctx, func() { nc.Close() })
		ch := noise.Channel{Mask: provider.Down, Mode: 2, Receive: true, ReceiveKbps: d.ReceiveKbps}
		var key [32]byte
		if private {
			key = d.Priv
			ch.Mode = 0
		} else {
			rand.Read(key[:])
		}
		session, e := noise.Connect(nc, key, d.Exit, d.SNI, d.Trust, ch)
		clear(key[:])
		if e != nil {
			stop()
			nc.Close()
			return nil, e
		}
		nc.SetDeadline(time.Now().Add(2 * time.Minute))
		return &Transfer{session, nc, stop}, nil
	}
}

func Sources(cfg *conf.Conf, sec *conf.Secrets, private bool) ([]Source, error) {
	if !cfg.Provider || len(cfg.Peers) != 1 {
		return nil, provider.ErrCert
	}
	if err := cfg.ValidateTLS(conf.RoleSpoke); err != nil {
		return nil, err
	}
	store, e := cfg.OpenTrust()
	if e != nil {
		return nil, e
	}
	trust, _ := store.Snapshot()
	now := uint64(time.Now().Unix())
	if private {
		if _, e = trust.Local(sec.Priv, false, provider.Down, now); e != nil {
			return nil, e
		}
	}
	home := cfg.Peers[0]
	addr, e := netip.ParseAddrPort(net.JoinHostPort(home.Endpoint, fmt.Sprint(home.EndpointPort)))
	if e != nil {
		return nil, e
	}
	nodes := []xlink.Node{{Key: home.Pub, Addr: addr, Modes: 3}}
	if len(cfg.SignedNodes) > 0 {
		list, e := xlink.Verify(cfg.SignedNodes, trust, now)
		if e != nil {
			return nil, e
		}
		current, ok := list.Find(home.Pub)
		if !ok {
			return nil, provider.ErrCert
		}
		nodes[0] = current
		for _, n := range list.Nodes {
			if n.Key != home.Pub {
				nodes = append(nodes, n)
			}
		}
	}
	var first, other []Source
	for i, n := range nodes {
		tlsName := cfg.TLSName
		if tlsName == home.Endpoint {
			tlsName = n.Addr.Addr().String()
		}
		carrier, e := transport.NewClientWithCA(tlsName, cfg.TLSCAFile, cfg.TLSCA)
		if e != nil {
			return nil, e
		}
		d := xlink.Dialer{Carrier: carrier, Exit: n.Key, Trust: trust, SNI: cfg.SNI, Brutal: cfg.BrutalBPS, ReceiveKbps: cfg.ReceiveRate()}
		if private {
			if n.Key != home.Pub {
				// Кэш внешнего URL остаётся на выходе. До входа нужен
				// допуск к пересылке, внутри заново проверяется xdown.
				if _, err := trust.Local(sec.Priv, false, provider.Tun|provider.Link|provider.Down, now); err != nil {
					continue
				}
				d.Exit = home.Pub
			}
			d.Priv = sec.Priv
		}
		var paths []Source
		for _, mode := range []byte{1, 2} {
			if mode&n.Modes == 0 || mode == 1 && cfg.Transport == "quic" || mode == 2 && cfg.Transport == "tcp" {
				continue
			}
			paths = append(paths, Direct(d, xlink.Path{Key: n.Key, Addr: n.Addr, Transport: mode}, private))
		}
		if len(paths) == 2 && i%2 != 0 {
			paths[0], paths[1] = paths[1], paths[0]
		}
		if len(paths) > 0 {
			first = append(first, paths[0])
			other = append(other, paths[1:]...)
		}
	}
	if len(first) == 0 {
		return nil, noise.ErrChannel
	}
	return append(first, other...), nil
}

type Options struct {
	Streams       func(int)    // число потоков, выделенных планировщиком xdown
	Measured      func(uint32) // кбит/с в первой многопоточной пробе
	automatic     bool
	Jobs          int  // 0 — адаптивно
	Authenticated bool // использовать удостоверение устройства и составные пути
	Progress      func(done, total int64)
}

func External(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}
func Down(ctx context.Context, c *conf.Conf, k *conf.Secrets, target, out string, opt Options) error {
	sources, e := Sources(c, k, External(target) || opt.Authenticated)
	if e != nil {
		return e
	}
	opt.automatic = c.ReceiveKbps == 0
	return Fetch(ctx, sources, target, out, opt)
}

func openSource(ctx context.Context, src Source, id [32]byte, url string) (*Transfer, Manifest, error) {
	t, e := src(ctx)
	if e != nil {
		return nil, Manifest{}, e
	}
	var m Manifest
	defer func() {
		if e != nil {
			t.close()
		}
	}()
	if url != "" {
		e = t.Write(ProxyOp, 0, []byte(url))
	} else {
		e = t.Write(ManifestOp, 0, id[:])
	}
	if e == nil {
		f, b, err := t.Read()
		if err != nil {
			e = err
		} else if f.Op != InfoOp || f.ID != 0 {
			e = noise.ErrChannel
		} else {
			m, e = ParseManifest(b)
			if e == nil && url == "" && m.ID != id {
				e = ErrDigest
			}
		}
	}
	if e != nil {
		return nil, Manifest{}, e
	}
	return t, m, nil
}
func (t *Transfer) receive(m Manifest, index int, buf []byte, file *os.File, rate uint32) error {
	id := uint32(index + 1)
	var request []byte
	if t.Channel.Receive && rate != t.Channel.ReceiveKbps {
		request = endian.AppendUint32(nil, rate)
		t.Channel.ReceiveKbps = rate
	}
	if e := t.Write(ChunkOp, id, request); e != nil {
		return e
	}
	off, n := m.extent(index)
	dst := buf[:n]
	for {
		f, b, e := t.Read()
		if e != nil {
			return e
		}
		if f.ID != id {
			return noise.ErrChannel
		}
		if f.Op == 3 && len(b) == 0 && len(dst) == 0 {
			break
		}
		if f.Op != 2 || len(b) == 0 || len(b) > len(dst) {
			return noise.ErrChannel
		}
		dst = dst[copy(dst, b):]
	}
	if sha256.Sum256(buf[:n]) != m.Hashes[index] {
		return ErrDigest
	}
	_, e := file.WriteAt(buf[:n], off)
	return e
}

// Не открываем старый .part на запись — он может оказаться жёсткой
// ссылкой. Сохраняем только целые проверенные куски, включая разреженные.
func resume(ctx context.Context, path string, m Manifest) (*os.File, []int, int64, error) {
	f, e := os.CreateTemp(filepath.Dir(path), ".xdown-*")
	if e != nil {
		return nil, nil, 0, e
	}
	name := f.Name()
	defer func() {
		if e != nil {
			f.Close()
			os.Remove(name)
		}
	}()
	prev, size, err := sharedFile(path, Limit)
	if err == nil {
		defer prev.Close()
	} else if !errors.Is(err, os.ErrNotExist) {
		e = err
		return nil, nil, 0, e
	}
	var todo []int
	var done int64
	buf, release := borrow(m.Piece)
	defer release()
	for i, h := range m.Hashes {
		if e = ctx.Err(); e != nil {
			return nil, nil, 0, e
		}
		off, n := m.extent(i)
		if off+int64(n) <= size {
			if _, e = prev.ReadAt(buf[:n], off); e != nil {
				return nil, nil, 0, e
			}
			if sha256.Sum256(buf[:n]) == h {
				if _, e = f.WriteAt(buf[:n], off); e != nil {
					return nil, nil, 0, e
				}
				done += int64(n)
				continue
			}
		}
		todo = append(todo, i)
	}
	if prev != nil {
		prev.Close()
	}
	original, statErr := f.Stat()
	if statErr != nil {
		e = statErr
		return nil, nil, 0, e
	}
	if e = f.Close(); e != nil {
		return nil, nil, 0, e
	}
	if e = os.Rename(name, path); e != nil {
		return nil, nil, 0, e
	}
	w, err := os.OpenFile(path, os.O_RDWR, 0600)
	if err != nil {
		return nil, nil, 0, err
	}
	opened, err := w.Stat()
	if err != nil || !os.SameFile(original, opened) {
		w.Close()
		return nil, nil, 0, errors.New("файл загрузки заменён")
	}
	return w, todo, done, nil
}

func Fetch(ctx context.Context, sources []Source, target, out string, opt Options) error {
	if len(sources) == 0 || opt.Jobs < 0 || opt.Jobs > 16 || out == "" {
		return noise.ErrChannel
	}
	var id [32]byte
	var url string
	if External(target) {
		url = target
	} else {
		b, e := hex.DecodeString(strings.TrimPrefix(target, "xdown://"))
		if e != nil || len(b) != 32 {
			return errors.New("нужен URL или SHA-256 объекта")
		}
		id = [32]byte(b)
	}
	if _, e := os.Lstat(out); !errors.Is(e, os.ErrNotExist) {
		if e != nil {
			return e
		}
		return os.ErrExist
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var t *Transfer
	var m Manifest
	var err error
	selected := 0
	for i, source := range sources {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		t, m, err = openSource(ctx, source, id, url)
		if err == nil {
			selected = i
			break
		}
	}
	if err != nil {
		return fmt.Errorf("манифест xdown недоступен: %w", err)
	}
	defer t.close()
	path := out + ".part"
	file, todo, done, err := resume(ctx, path, m)
	if err != nil {
		return err
	}
	defer file.Close()
	if opt.Progress != nil {
		opt.Progress(done, m.Size)
	}
	if err = fetchPieces(ctx, sources, selected, t, file, m, todo, done, opt); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	h := sha256.New()
	if _, err = io.Copy(h, file); err != nil {
		return err
	}
	if [32]byte(h.Sum(nil)) != m.ID {
		return ErrDigest
	}
	st, err := file.Stat()
	if err != nil {
		return err
	}
	if err = file.Sync(); err != nil {
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	cur, err := os.Lstat(path)
	if err != nil || !os.SameFile(st, cur) {
		return errors.New("файл загрузки заменён")
	}
	if err = os.Link(path, out); err != nil {
		return err
	}
	return os.Remove(path)
}

type pieceResult struct {
	worker int
	index  int
	err    error
	stats  xlink.Counters
}

func fetchPieces(ctx context.Context, sources []Source, selected int, initial *Transfer, file *os.File, m Manifest, todo []int, done int64, opt Options) error {
	if len(todo) == 0 {
		initial.finish()
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	jobs := make(chan int)
	results := make(chan pieceResult, 16)
	var wg sync.WaitGroup
	// Незанятые зеркала могут ещё ждать манифеста. Когда данных
	// уже достаточно, прерываем только открытие, чтобы действующие
	// сессии успели подтвердить последнюю запись перед закрытием.
	opening, stopOpening := context.WithCancel(ctx)
	defer func() { close(jobs); stopOpening(); wg.Wait(); cancel() }()
	report := func(result pieceResult) {
		select {
		case results <- result:
		case <-ctx.Done():
		}
	}
	probe := receiveProbe{started: time.Now()}
	var width atomic.Uint32
	active, attempts := 0, 0
	setWidth := func() {
		width.Store(uint32(active))
		if opt.Streams != nil {
			opt.Streams(active)
		}
	}
	if opt.Streams != nil {
		defer opt.Streams(0)
	}
	start := func() {
		serial := attempts
		active++
		setWidth()
		attempts++
		wg.Go(func() {
			t := initial
			if serial != 0 {
				src := sources[(selected+serial)%len(sources)]
				var other Manifest
				var e error
				worker, stop := context.WithCancel(ctx)
				defer stop()
				detach := context.AfterFunc(opening, stop)
				t, other, e = openSource(worker, src, m.ID, "")
				detach()
				if e == nil {
					defer t.close()
					if other.Root != m.Root || other.Size != m.Size {
						e = ErrDigest
					}
				}
				if e != nil {
					report(pieceResult{index: -1, err: e})
					return
				}
			}
			buf, release := borrow(m.Piece)
			defer release()
			offer := t.Channel.ReceiveKbps
			for i := range jobs {
				rate := offer
				if opt.automatic && probe.rate.Load() != 0 {
					rate = probe.rate.Load()
				}
				// Гостевые соединения используют независимые ключи. Для
				// них долю считает клиент, для устройства это делает хаб.
				if t.Channel.Mode == 2 {
					rate /= max(1, width.Load())
				}
				e := t.receive(m, i, buf, file, rate)
				report(pieceResult{serial, i, e, xlink.Stats(t.Conn)})
				if e != nil {
					return
				}
			}
			t.finish()
		})
	}
	goal := opt.Jobs
	if goal == 0 {
		goal = 2
	}
	goal = min(goal, len(todo))
	remaining := len(todo)
	for active < goal {
		start()
	}
	var detector xlink.Detector
	last, base := time.Now(), done
	var prev uint32
	epoch, origin := last, base
	growing := opt.Jobs == 0
	var lastError error
	for remaining > 0 {
		if active == 0 {
			if attempts >= len(sources)+goal+2 {
				return lastError
			}
			start()
		}
		var send chan int
		i := 0
		if len(todo) != 0 {
			send = jobs
			i = todo[0]
		}
		select {
		case <-ctx.Done():
			cancel()
			return ctx.Err()
		case send <- i:
			todo = todo[1:]
		case r := <-results:
			if r.err != nil {
				active--
				setWidth()
				lastError = r.err
				if r.index >= 0 {
					todo = append(todo, r.index)
				}
				if attempts < len(sources)+goal && active < goal && remaining > active {
					start()
				}
				continue
			}
			remaining--
			_, size := m.extent(r.index)
			done += int64(size)
			if opt.automatic {
				if rate := probe.observe(time.Now(), r.worker, size); rate > 0 && opt.Measured != nil {
					opt.Measured(rate)
				}
			}
			if opt.Progress != nil {
				opt.Progress(done, m.Size)
			}
			if dt := time.Since(last); growing && dt >= 100*time.Millisecond {
				rate := uint32((done - base) * 8 / dt.Milliseconds())
				sm := xlink.Sample{Rate: rate, RTT: r.stats.RTT}
				if r.stats.Sent > 0 {
					sm.Loss = uint32(1000 * r.stats.Lost / r.stats.Sent)
				}
				kind, _, _ := detector.Push(sm, xlink.Capacity{}, xlink.Capacity{})
				last, base = time.Now(), done
				if kind == xlink.Congestion || kind == xlink.Endpoint || detector.Candidate {
					growing = false
				}
				if last.Sub(epoch) < 300*time.Millisecond {
					continue
				}
				avg := uint32((done - origin) * 8 / last.Sub(epoch).Milliseconds())
				if prev != 0 && uint64(avg)*100 <= uint64(prev)*103 {
					growing = false
				}
				if growing && goal < 16 && active == goal && remaining > goal {
					goal = min(16, remaining, goal*2)
					for active < goal {
						start()
					}
				}
				epoch, origin, prev = last, done, avg
			}
		}
	}
	return nil
}
