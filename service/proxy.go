package service

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/splify2/xsteer/noise"
)

const proxyLimit = 256 << 20

var excluded = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("168.63.129.16/32"),
}

func public(a netip.Addr) bool {
	if !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, prefix := range excluded {
		if prefix.Contains(a) {
			return false
		}
	}
	return true
}
func externalURL(raw string) (*url.URL, error) {
	u, e := url.Parse(raw)
	if e != nil || len(raw) > 4096 || u.Hostname() == "" || u.User != nil || u.Fragment != "" ||
		(u.Scheme != "http" && u.Scheme != "https") || u.Port() != "" && !(u.Scheme == "http" && u.Port() == "80" || u.Scheme == "https" && u.Port() == "443") {
		return nil, noise.ErrChannel
	}
	return u, nil
}
func fetchURL(ctx context.Context, raw string, file *os.File) (int64, error) {
	u, e := externalURL(raw)
	if e != nil {
		return 0, e
	}
	ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip4", u.Hostname())
	if e != nil || len(ips) == 0 {
		return 0, noise.ErrChannel
	}
	for _, a := range ips {
		if !public(a.Unmap()) {
			return 0, noise.ErrChannel
		}
	}
	// Пин адреса на весь запрос, включая каждый Range. Host и TLS SNI
	// остаются исходными. Не используем прокси среды или редиректы.
	tr := &http.Transport{DisableCompression: true, MaxResponseHeaderBytes: 32768, ResponseHeaderTimeout: 10 * time.Second,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			_, port, e := net.SplitHostPort(addr)
			if e != nil {
				return nil, e
			}
			d := net.Dialer{Timeout: 5 * time.Second}
			return d.DialContext(ctx, "tcp4", net.JoinHostPort(ips[0].Unmap().String(), port))
		}}
	defer tr.CloseIdleConnections()
	return ranges(ctx, &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, raw, file)
}
func ranges(ctx context.Context, c *http.Client, raw string, file *os.File) (int64, error) {
	do := func(ctx context.Context, method string, first, last int64, tag string) (*http.Response, error) {
		req, e := http.NewRequestWithContext(ctx, method, raw, nil)
		if e != nil {
			return nil, e
		}
		req.Header.Set("Accept-Encoding", "identity")
		if tag != "" {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", first, last))
			req.Header.Set("If-Match", tag)
		}
		return c.Do(req)
	}
	head, e := do(ctx, "HEAD", 0, 0, "")
	if e != nil {
		return 0, e
	}
	head.Body.Close()
	size := head.ContentLength
	if head.StatusCode == http.StatusMethodNotAllowed || head.StatusCode == http.StatusNotImplemented {
		size = -1
	} else if head.StatusCode != 200 || size > proxyLimit {
		return 0, noise.ErrChannel
	}
	tag := head.Header.Get("ETag")
	if !strings.HasPrefix(tag, "\"") || !strings.HasSuffix(tag, "\"") || size < 512<<10 || head.Header.Get("Accept-Ranges") != "bytes" {
		res, e := do(ctx, "GET", 0, 0, "")
		if e != nil {
			return 0, e
		}
		defer res.Body.Close()
		if res.StatusCode != 200 || res.ContentLength > proxyLimit {
			return 0, noise.ErrChannel
		}
		n, e := io.Copy(file, io.LimitReader(res.Body, proxyLimit+1))
		if n > proxyLimit || size >= 0 && n != size {
			return 0, noise.ErrChannel
		}
		return n, e
	}
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan error, 4)
	for i := int64(0); i < 4; i++ {
		first, end := size*i/4, size*(i+1)/4
		go func() {
			results <- func() error {
				res, e := do(work, "GET", first, end-1, tag)
				if e != nil {
					return e
				}
				defer res.Body.Close()
				if res.StatusCode != 206 || res.ContentLength != end-first || res.Header.Get("ETag") != tag ||
					res.Header.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", first, end-1, size) {
					return noise.ErrChannel
				}
				_, e = io.CopyN(io.NewOffsetWriter(file, first), res.Body, end-first)
				return e
			}()
		}()
	}
	var failure error
	for range 4 {
		if e := <-results; e != nil && failure == nil {
			failure = e
			cancel()
		}
	}
	return size, failure
}

type cacheKey struct{ device, id [32]byte }
type cached struct {
	path string
	m    Manifest
}
type Proxy struct {
	mu      sync.Mutex
	recent  map[[32]byte]time.Time
	active  int
	entries map[cacheKey]cached
}

func (p *Proxy) admit(key [32]byte, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.recent == nil {
		p.recent = make(map[[32]byte]time.Time)
		p.entries = make(map[cacheKey]cached)
	}
	for k, t := range p.recent {
		if now.Sub(t) >= 15*time.Second {
			delete(p.recent, k)
		}
	}
	if p.active >= 4 || len(p.recent) >= 256 || !p.recent[key].IsZero() {
		return false
	}
	p.recent[key] = now
	p.active++
	return true
}
func (p *Proxy) lookup(device, id [32]byte) (*os.File, Manifest, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	v, ok := p.entries[cacheKey{device, id}]
	if !ok {
		return nil, Manifest{}, false
	}
	file, _, err := sharedFile(v.path, proxyLimit)
	return file, v.m, err == nil
}
func (p *Proxy) serve(ctx context.Context, s *noise.Session, key [32]byte, raw, dir string) (err error) {
	if s.Channel.Mode != 0 || s.Channel.Peer.Key != key || !p.admit(key, time.Now()) {
		return noise.ErrChannel
	}
	var n int64
	defer func() {
		p.mu.Lock()
		p.active--
		p.mu.Unlock()
		log.Printf("xdown HTTP устройство=%x байт=%d успех=%t", key[:8], n, err == nil)
	}()
	f, err := os.CreateTemp(dir, ".remote-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	ctx, cancel := context.WithTimeout(ctx, 75*time.Second)
	defer cancel()
	n, err = fetchURL(ctx, raw, f)
	if err != nil {
		return noise.ErrChannel
	}
	m, err := digest(io.NewSectionReader(f, 0, n), n)
	if err != nil {
		return err
	}
	k := cacheKey{key, m.ID}
	p.mu.Lock()
	p.entries[k] = cached{f.Name(), m}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		if p.entries[k].path == f.Name() {
			delete(p.entries, k)
		}
		p.mu.Unlock()
	}()
	return servePieces(s, f, m)
}
