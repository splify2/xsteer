package service

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/splify2/xsteer/noise"
)

type Release struct {
	Target string
	Build  uint64
	ID     [32]byte
	Raw    []byte
}

var targetRE = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{1,62}$")
var ErrVersion = errors.New("нет более новой версии")

func VerifyRelease(raw []byte, pin string) (Release, error) {
	var r Release
	key, e := base64.StdEncoding.Strict().DecodeString(pin)
	if e != nil || len(key) != ed25519.PublicKeySize || len(raw) > 8168 {
		return r, noise.ErrChannel
	}
	var msg, sig []byte
	if len(raw) >= 109 && string(raw[:4]) == "XSU1" {
		n := int(raw[4])
		if len(raw) != 109+n {
			return r, noise.ErrChannel
		}
		r.Target = string(raw[5 : 5+n])
		if strings.HasPrefix(r.Target, "windows-") {
			return r, noise.ErrChannel
		}
		r.Build = endian.Uint64(raw[5+n:])
		r.ID = [32]byte(raw[13+n:])
		msg, sig = raw[:45+n], raw[45+n:]
	} else {
		var m struct {
			Arch, SHA256, Signature, URL string
			Build                        uint64
		}
		if json.Unmarshal(raw, &m) != nil || (m.Arch != "amd64" && m.Arch != "arm64") || strings.ContainsAny(m.URL, "\r\n") {
			return r, noise.ErrChannel
		}
		id, e := hex.DecodeString(m.SHA256)
		if e != nil || len(id) != 32 {
			return r, noise.ErrChannel
		}
		r.Target = "windows-" + m.Arch
		r.Build = m.Build
		r.ID = [32]byte(id)
		msg = fmt.Appendf(nil, "xsteer/windows/v1\n%s\n%d\n%s\n%s\n", m.Arch, m.Build, m.SHA256, m.URL)
		sig, e = base64.StdEncoding.Strict().DecodeString(m.Signature)
		if e != nil {
			return r, noise.ErrChannel
		}
	}
	if r.Build == 0 || !targetRE.MatchString(r.Target) || !ed25519.Verify(key, msg, sig) {
		return Release{}, noise.ErrChannel
	}
	r.Raw = raw
	return r, nil
}

var releaseLock sync.Mutex

func PublishUpdate(dir, path string, raw []byte, pin string) error {
	r, e := VerifyRelease(raw, pin)
	if e != nil {
		return e
	}
	releaseLock.Lock()
	defer releaseLock.Unlock()
	dst := filepath.Join(dir, r.Target+".update")
	if b, err := os.ReadFile(dst); err == nil {
		prev, e := VerifyRelease(b, pin)
		if e != nil || prev.Build > r.Build || prev.Build == r.Build && prev.ID != r.ID {
			return ErrVersion
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, size, e := sharedFile(path, Limit)
	if e != nil {
		return e
	}
	defer f.Close()
	h := sha256.New()
	if _, e = io.CopyN(h, f, size); e != nil || size == 0 || [32]byte(h.Sum(nil)) != r.ID {
		return ErrDigest
	}
	id, e := Publish(dir, path)
	if e != nil {
		return e
	}
	if id != r.ID {
		return ErrDigest
	}
	return atomicFile(dir, dst, raw)
}
func serveUpdate(s *noise.Session, dir, target string) error {
	if !targetRE.MatchString(target) {
		return noise.ErrChannel
	}
	f, _, e := sharedFile(filepath.Join(dir, target+".update"), 8168)
	if e != nil {
		return e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 8169))
	if e != nil {
		return e
	}
	if e = s.Write(SignedOp, 0, b); e != nil {
		return e
	}
	a, p, e := s.Read()
	if e != nil || a.ID != 0 || a.Op != 4 || len(p) != 0 {
		return noise.ErrChannel
	}
	return nil
}
func latest(ctx context.Context, src Source, target, pin string) (Release, error) {
	t, e := src(ctx)
	if e != nil {
		return Release{}, e
	}
	defer t.close()
	if e = t.Write(UpdateOp, 0, []byte(target)); e != nil {
		return Release{}, e
	}
	f, b, e := t.Read()
	if e != nil || f.Op != SignedOp || f.ID != 0 {
		return Release{}, noise.ErrChannel
	}
	r, e := VerifyRelease(append([]byte(nil), b...), pin)
	if e != nil || r.Target != target {
		return Release{}, noise.ErrChannel
	}
	t.finish()
	return r, nil
}
func Latest(ctx context.Context, sources []Source, target, pin string, current uint64) (Release, error) {
	var chosen Release
	for _, src := range sources {
		if ctx.Err() != nil {
			return Release{}, ctx.Err()
		}
		r, e := latest(ctx, src, target, pin)
		if e == nil && r.Build > chosen.Build {
			chosen = r
		}
		if chosen.Build > current {
			return chosen, nil
		}
	}
	if chosen.Build != 0 {
		return Release{}, ErrVersion
	}
	return Release{}, errors.New("не найден подписанный манифест для " + target)
}
