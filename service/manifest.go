package service

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"sync"

	"github.com/splify2/xsteer/noise"
)

const (
	ManifestOp = 7 + iota
	InfoOp
	ChunkOp
	ProxyOp
	UpdateOp
	SignedOp
)
const maxPieces = 128

var endian = binary.BigEndian
var ErrDigest = errors.New("xdown: не совпал SHA-256")

type Manifest struct {
	Size     int64
	Piece    int
	ID, Root [32]byte
	Hashes   [][32]byte
}

func pieceSize(size int64) int {
	n := 256 << 10
	for size > int64(n)*maxPieces && n < 8<<20 {
		n *= 2
	}
	return n
}
func (m Manifest) extent(i int) (int64, int) {
	off := int64(i) * int64(m.Piece)
	return off, min(m.Piece, int(m.Size-off))
}
func merkle(leaves [][32]byte) [32]byte {
	if len(leaves) == 0 {
		return sha256.Sum256(nil)
	}
	var tree [maxPieces][32]byte
	n := copy(tree[:], leaves)
	for n > 1 {
		for i := 0; i < n; i += 2 {
			var pair [64]byte
			copy(pair[:], tree[i][:])
			copy(pair[32:], tree[min(i+1, n-1)][:])
			tree[i/2] = sha256.Sum256(pair[:])
		}
		n = (n + 1) / 2
	}
	return tree[0]
}
func (m Manifest) encode() []byte {
	b := make([]byte, 80+32*len(m.Hashes))
	copy(b, "XDM1")
	endian.PutUint64(b[4:], uint64(m.Size))
	endian.PutUint32(b[12:], uint32(m.Piece))
	copy(b[16:], m.ID[:])
	copy(b[48:], m.Root[:])
	for i, h := range m.Hashes {
		copy(b[80+32*i:], h[:])
	}
	return b
}
func ParseManifest(b []byte) (Manifest, error) {
	var m Manifest
	if len(b) < 80 || string(b[:4]) != "XDM1" || endian.Uint64(b[4:]) > Limit {
		return m, noise.ErrChannel
	}
	m.Size = int64(endian.Uint64(b[4:]))
	m.Piece = pieceSize(m.Size)
	count := (int(m.Size) + m.Piece - 1) / m.Piece
	if int(endian.Uint32(b[12:])) != m.Piece || len(b) != 80+32*count {
		return m, noise.ErrChannel
	}
	m.ID = [32]byte(b[16:])
	m.Root = [32]byte(b[48:])
	m.Hashes = make([][32]byte, count)
	for i := range m.Hashes {
		m.Hashes[i] = [32]byte(b[80+32*i:])
	}
	if m.Root != merkle(m.Hashes) {
		return Manifest{}, ErrDigest
	}
	return m, nil
}

var buffers [6]sync.Pool

func borrow(size int) ([]byte, func()) {
	index := 0
	for n := 256 << 10; n < size; n *= 2 {
		index++
	}
	pool := &buffers[index]
	v, ok := pool.Get().(*[]byte)
	if !ok {
		b := make([]byte, size)
		v = &b
	}
	return *v, func() { pool.Put(v) }
}
func digest(r io.Reader, n int64) (Manifest, error) {
	m := Manifest{Size: n, Piece: pieceSize(n)}
	buf, release := borrow(m.Piece)
	defer release()
	h := sha256.New()
	for n > 0 {
		block := buf[:min(n, int64(len(buf)))]
		if _, err := io.ReadFull(r, block); err != nil {
			return m, err
		}
		h.Write(block)
		m.Hashes = append(m.Hashes, sha256.Sum256(block))
		n -= int64(len(block))
	}
	m.Root = merkle(m.Hashes)
	h.Sum(m.ID[:0])
	return m, nil
}

var legacy sync.Mutex

func published(dir string, id [32]byte) (*os.File, Manifest, error) {
	f, size, e := sharedFile(name(dir, id, ".pub"), Limit)
	if e != nil {
		return nil, Manifest{}, e
	}
	path := name(dir, id, ".xdm")
	for i := 0; i < 2; i++ {
		if i == 1 {
			legacy.Lock()
			defer legacy.Unlock()
		}
		if cache, _, err := sharedFile(path, 80+maxPieces*32); err == nil {
			b, err := io.ReadAll(io.LimitReader(cache, 80+maxPieces*32+1))
			cache.Close()
			if m, ok := ParseManifest(b); err == nil && ok == nil && m.Size == size && m.ID == id {
				return f, m, nil
			}
		}
	}
	m, e := digest(f, size)
	if e != nil || m.ID != id {
		f.Close()
		return nil, Manifest{}, ErrDigest
	}
	_ = atomicFile(dir, path, m.encode())
	return f, m, nil
}
func servePieces(s *noise.Session, file *os.File, m Manifest) error {
	defer file.Close()
	if e := s.Write(InfoOp, 0, m.encode()); e != nil {
		return e
	}
	var seen [maxPieces]bool
	for {
		f, b, e := s.Read()
		if e != nil {
			return e
		}
		if len(b) != 0 {
			if f.Op != ChunkOp || !s.Channel.Receive || s.SetReceive == nil || len(b) != 4 || endian.Uint32(b) > noise.MaxReceiveKbps {
				return noise.ErrChannel
			}
			s.SetReceive(endian.Uint32(b))
		}
		if f.Op == 4 && f.ID == 0 {
			return nil
		}
		if f.Op != ChunkOp || f.ID == 0 || f.ID > uint32(len(m.Hashes)) || seen[f.ID-1] {
			return noise.ErrChannel
		}
		seen[f.ID-1] = true
		off, n := m.extent(int(f.ID) - 1)
		if e = s.SendFile(file, off, n, f.ID); e != nil {
			return e
		}
		if e = s.Write(3, f.ID, nil); e != nil {
			return e
		}
	}
}
