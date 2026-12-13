// Package service обслуживает xlink и xdown вне таблицы маршрутизации.
package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
)

const Limit = 1 << 30

var Pending = errors.New("заявка ожидает одобрения")
var queue sync.Mutex
var slots = make(chan struct{}, 8)
var privateSlots = make(chan struct{}, 16)

func name(dir string, k [32]byte, suffix string) string {
	return filepath.Join(dir, hex.EncodeToString(k[:])+suffix)
}
func sharedFile(path string, limit int64) (*os.File, int64, error) {
	info, e := os.Lstat(path)
	if e != nil {
		return nil, 0, e
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, 0, noise.ErrChannel
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, 0, e
	}
	return f, info.Size(), nil
}
func atomicFile(dir, path string, b []byte) error {
	f, e := os.CreateTemp(dir, ".xlink-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	if e = errors.Join(e, f.Close()); e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}
func Approve(dir string, key [32]byte, chain []byte, setting string) error {
	if _, e := os.Stat(name(dir, key, ".request")); e != nil {
		return e
	}
	if a, e := provider.ParseChain(chain); e != nil || a[len(a)-1].Key != key || (a[len(a)-1].Role != provider.Device && a[len(a)-1].Role != provider.Admin) {
		return provider.ErrCert
	}
	ip, e := netip.ParsePrefix(setting)
	if e != nil || !ip.Addr().Is4() {
		return noise.ErrChannel
	}
	b := binary.BigEndian.AppendUint16(nil, uint16(len(chain)))
	b = append(b, chain...)
	return atomicFile(dir, name(dir, key, ".approved"), append(b, setting...))
}

func request(dir string, key [32]byte) error {
	queue.Lock()
	defer queue.Unlock()
	path := name(dir, key, ".request")
	if _, e := os.Stat(path); e == nil {
		return nil
	}
	files, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	count := 0
	for _, f := range files {
		if strings.HasSuffix(f.Name(), ".request") {
			count++
		}
	}
	if count >= 256 {
		return noise.ErrChannel
	}
	return atomicFile(dir, path, []byte(base64.StdEncoding.EncodeToString(key[:])+"\n"))
}
func Serve(s *noise.Session, dir string, key [32]byte, revoked [][32]byte) error {
	return (*Proxy)(nil).Serve(context.Background(), s, dir, key, revoked)
}
func (proxy *Proxy) Serve(ctx context.Context, s *noise.Session, dir string, key [32]byte, revoked [][32]byte) error {
	if dir == "" {
		return noise.ErrChannel
	}
	pool := slots
	if s.Channel.Mask == provider.Down && s.Channel.Mode == 0 {
		pool = privateSlots
	}
	select {
	case pool <- struct{}{}:
		defer func() { <-pool }()
	default:
		return noise.ErrChannel
	}
	f, p, e := s.Read()
	if e != nil {
		return noise.ErrChannel
	}
	switch s.Channel.Mask {
	case provider.Link:
		if s.Channel.Mode == 0 {
			if f.Op != 5 || f.ID != 0 || len(p) != 0 || len(revoked) > 64 {
				return noise.ErrChannel
			}
			out := make([]byte, 0, len(revoked)*32)
			for _, k := range revoked {
				out = append(out, k[:]...)
			}
			if e = s.Write(6, 0, out); e != nil {
				return e
			}
			break
		}
		if f.Op != 1 || s.Channel.Mode != 1 || f.ID != 0 || len(p) != 0 {
			return noise.ErrChannel
		}
		file, _, e := sharedFile(name(dir, key, ".approved"), provider.MaxChain+32)
		if errors.Is(e, os.ErrNotExist) {
			if e = request(dir, key); e != nil {
				return e
			}
			if e = s.Write(2, 0, nil); e != nil {
				return e
			}
		} else {
			if e != nil {
				return e
			}
			defer file.Close()
			out, e := io.ReadAll(io.LimitReader(file, provider.MaxChain+33))
			if e != nil || len(out) > provider.MaxChain+32 {
				return noise.ErrChannel
			}
			if e = s.Write(3, 0, out); e != nil {
				return e
			}
		}
	case provider.Down:
		if f.Op == UpdateOp && f.ID == 0 {
			return serveUpdate(s, dir, string(p))
		}
		if proxy != nil && f.Op == ProxyOp && f.ID == 0 && s.Channel.Mode == 0 {
			return proxy.serve(ctx, s, key, string(p), dir)
		}
		if f.Op == ManifestOp && f.ID == 0 && len(p) == 32 {
			if proxy != nil && s.Channel.Mode == 0 {
				if file, m, ok := proxy.lookup(key, [32]byte(p)); ok {
					return servePieces(s, file, m)
				}
			}
			file, m, e := published(dir, [32]byte(p))
			if e != nil {
				return e
			}
			return servePieces(s, file, m)
		}
		if f.Op != 1 || len(p) != 40 {
			return noise.ErrChannel
		}
		off := binary.BigEndian.Uint64(p[32:])
		file, n, e := sharedFile(name(dir, [32]byte(p), ".pub"), Limit)
		if e != nil {
			return e
		}
		defer file.Close()
		if off > uint64(n) {
			return noise.ErrChannel
		}
		r := io.NewSectionReader(file, int64(off), n-int64(off))
		var buf [8168]byte
		for {
			k, e := r.Read(buf[:])
			if k > 0 {
				if s.Pace != nil {
					if err := s.Pace(k); err != nil {
						return err
					}
				}
				if err := s.Write(2, f.ID, buf[:k]); err != nil {
					return err
				}
			}
			if e == io.EOF {
				break
			}
			if e != nil {
				return e
			}
		}
		if e = s.Write(3, f.ID, nil); e != nil {
			return e
		}
	default:
		return noise.ErrChannel
	}
	// Дождаться приёма последней записи, прежде чем закрыть QUIC.
	ack, p, e := s.Read()
	if e != nil || ack.ID != f.ID || ack.Op != 4 || len(p) != 0 {
		return noise.ErrChannel
	}
	return nil
}

// Запреты хаба дополняют местный список. Снять прежний запрет хаб не может.
func mergeRevoked(old [][32]byte, p []byte) ([][32]byte, error) {
	if len(p)%32 != 0 || len(p) > 64*32 || len(old) > 64 {
		return nil, noise.ErrChannel
	}
	out := slices.Clone(old)
	for len(p) > 0 {
		key := [32]byte(p)
		p = p[32:]
		if slices.Contains(out, key) {
			continue
		}
		if len(out) == 64 {
			return nil, noise.ErrChannel
		}
		out = append(out, key)
	}
	return out, nil
}

func Revocations(s *noise.Session, t provider.Trust) ([][32]byte, error) {
	if s.Channel.Mode != 0 || s.Channel.Mask != provider.Link {
		return nil, noise.ErrChannel
	}
	if err := s.Write(5, 0, nil); err != nil {
		return nil, err
	}
	f, p, e := s.Read()
	if e != nil || f.ID != 0 || f.Op != 6 {
		return nil, noise.ErrChannel
	}
	out, err := mergeRevoked(t.Revoked, p)
	if err != nil {
		return nil, err
	}
	return out, finish(s, 0)
}

func Enroll(s *noise.Session, t provider.Trust, key [32]byte, now uint64) ([]byte, string, error) {
	if e := s.Write(1, 0, nil); e != nil {
		return nil, "", e
	}
	f, p, e := s.Read()
	if e != nil {
		return nil, "", e
	}
	if f.ID != 0 {
		return nil, "", noise.ErrChannel
	}
	if f.Op == 2 && len(p) == 0 {
		finish(s, 0)
		return nil, "", Pending
	}
	if f.Op != 3 || len(p) < 2 {
		return nil, "", noise.ErrChannel
	}
	n := int(binary.BigEndian.Uint16(p))
	if n+2 >= len(p) {
		return nil, "", noise.ErrChannel
	}
	chain := p[2 : 2+n]
	if _, e = t.Verify(chain, key, false, provider.Tun, now); e != nil {
		return nil, "", e
	}
	setting := string(p[2+n:])
	ip, e := netip.ParsePrefix(setting)
	if e != nil || !ip.Addr().Is4() {
		return nil, "", noise.ErrChannel
	}
	return chain, setting, finish(s, 0)
}

func Publish(dir, path string) ([32]byte, error) {
	var id [32]byte
	f, size, e := sharedFile(path, Limit)
	if e != nil {
		return id, e
	}
	defer f.Close()
	out, e := os.CreateTemp(dir, ".xdown-")
	if e != nil {
		return id, e
	}
	defer os.Remove(out.Name())
	m, e := digest(io.TeeReader(f, out), size)
	if e = errors.Join(e, out.Close()); e != nil {
		return id, e
	}
	id = m.ID
	if e = atomicFile(dir, name(dir, id, ".xdm"), m.encode()); e != nil {
		return id, e
	}
	return id, os.Rename(out.Name(), name(dir, id, ".pub"))
}
func Download(s *noise.Session, id [32]byte, output string) error {
	part := output + ".part"
	f, e := os.OpenFile(part, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if errors.Is(e, os.ErrExist) {
		info, err := os.Lstat(part)
		if err != nil || !info.Mode().IsRegular() || info.Size() > Limit {
			return noise.ErrChannel
		}
		f, e = os.OpenFile(part, os.O_RDWR, 0600)
	}
	if e != nil {
		return e
	}
	defer f.Close()
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, Limit+1))
	if e != nil || n > Limit {
		return noise.ErrChannel
	}
	if e = s.Write(1, 1, binary.BigEndian.AppendUint64(id[:], uint64(n))); e != nil {
		return e
	}
	for {
		frame, p, e := s.Read()
		if e != nil {
			return e
		}
		if frame.ID != 1 {
			return noise.ErrChannel
		}
		if frame.Op == 3 && len(p) == 0 {
			break
		}
		n += int64(len(p))
		if frame.Op != 2 || len(p) == 0 || n > Limit {
			return noise.ErrChannel
		}
		if _, e = f.Write(p); e != nil {
			return e
		}
		h.Write(p)
	}
	if [32]byte(h.Sum(nil)) != id {
		return fmt.Errorf("SHA-256 не совпал, проверьте %s", part)
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Link(part, output); e != nil {
		return e
	}
	finish(s, 1)
	return os.Remove(part)
}

// Сервер закрывает поток после подтверждения. Ждём закрытия, чтобы
// CONNECTION_CLOSE клиента не опередил последнюю запись QUIC.
func finish(s *noise.Session, id uint32) error {
	if e := s.Write(4, id, nil); e != nil {
		return e
	}
	if _, _, e := s.Read(); e == nil {
		return noise.ErrChannel
	}
	return nil
}
