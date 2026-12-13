package desktop

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/splify2/xsteer/service"
	"golang.org/x/time/rate"
)

func TestDownResume(t *testing.T) {
	st := local(t, true)
	data := make([]byte, 3<<20+17)
	rand.Read(data)
	path := filepath.Join(t.TempDir(), "input")
	if e := os.WriteFile(path, data, 0600); e != nil {
		t.Fatal(e)
	}
	id, e := service.Publish(st.dir, path)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	e = st.p.Down(ctx, fmt.Sprintf("%x", id), path+".cancel", service.Options{Jobs: 16, Progress: func(n, total int64) {
		if n > 0 {
			cancel()
		}
	}})
	if !errors.Is(e, context.Canceled) {
		t.Fatal("отмена", e)
	}
	if _, e := os.Stat(path + ".cancel"); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("выдан неполный файл")
	}
	for _, mode := range []string{"tcp", "quic", "auto"} {
		p, e := st.p.SetTransport(mode)
		if e != nil {
			t.Fatal(e)
		}
		dst := path + mode
		partial := bytes.Clone(data[:1<<20])
		partial[0] ^= 1
		if e = os.WriteFile(dst+".part", partial, 0600); e != nil {
			t.Fatal(e)
		}
		first := int64(-1)
		e = p.Down(t.Context(), fmt.Sprintf("%x", id), dst, service.Options{Jobs: 4, Progress: func(done, total int64) {
			if first < 0 {
				first = done
			}
		}})
		if e != nil || first != 3<<18 {
			t.Fatal(mode, e, first)
		}
		b, e := os.ReadFile(dst)
		if e != nil || !bytes.Equal(b, data) {
			t.Fatal(mode, e)
		}
		if !errors.Is(p.Download(t.Context(), id, dst), os.ErrExist) {
			t.Fatal("перезапись")
		}
	}
}

func TestDownSlowMirror(t *testing.T) {
	st := local(t, true)
	path := filepath.Join(t.TempDir(), "source")
	if err := os.WriteFile(path, make([]byte, 1<<20), 0600); err != nil {
		t.Fatal(err)
	}
	id, err := service.Publish(st.dir, path)
	if err != nil {
		t.Fatal(err)
	}
	c, k, err := st.p.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer k.Wipe()
	sources, err := service.Sources(c, k, false)
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	slow := func(ctx context.Context) (*service.Transfer, error) {
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	err = service.Fetch(ctx, []service.Source{sources[0], slow}, fmt.Sprintf("%x", id), path+".result", service.Options{Jobs: 2})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	default:
		t.Fatal("второе зеркало не открывалось")
	}
}

func policed(t *testing.T, port int) int {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	ctx := t.Context()
	path := rate.NewLimiter(32<<20, 65536)
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func() {
				defer c.Close()
				b, e := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
				if e != nil {
					return
				}
				defer b.Close()
				go io.Copy(b, c)
				per := rate.NewLimiter(8<<20, 65536)
				buf := make([]byte, 65536)
				for {
					n, e := b.Read(buf)
					if n > 0 {
						if per.WaitN(ctx, n) != nil || path.WaitN(ctx, n) != nil {
							return
						}
						if _, err := c.Write(buf[:n]); err != nil {
							return
						}
					}
					if e != nil {
						return
					}
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}
func TestDownSpeed(t *testing.T) {
	if os.Getenv("XDOWN_BENCH") == "" {
		t.Skip("XDOWN_BENCH=1")
	}
	data := make([]byte, 32<<20)
	rand.Read(data)
	path := filepath.Join(t.TempDir(), "blob")
	if e := os.WriteFile(path, data, 0600); e != nil {
		t.Fatal(e)
	}
	var sources [2][]service.Source
	var target string
	for range 2 {
		st := local(t, true)
		id, e := service.Publish(st.dir, path)
		if e != nil {
			t.Fatal(e)
		}
		target = fmt.Sprintf("%x", id)
		p := st.register(t)
		c, s, e := p.Open()
		if e != nil {
			t.Fatal(e)
		}
		c.Transport = "tcp"
		for i := range 2 {
			if i == 1 {
				c.Peers[0].EndpointPort = policed(t, c.Peers[0].EndpointPort)
			}
			src, e := service.Sources(c, s, true)
			if e != nil {
				t.Fatal(e)
			}
			sources[i] = append(sources[i], src[0])
		}
		s.Wipe()
	}
	for i, set := range sources {
		for _, paths := range []int{1, 2} {
			for _, j := range []int{1, 4, 16, 0} {
				ctx, stop := context.WithTimeout(t.Context(), time.Minute)
				start := time.Now()
				if e := service.Fetch(ctx, set[:paths], target, path+".out", service.Options{Jobs: j}); e != nil {
					stop()
					t.Fatal(e)
				}
				t.Logf("policer=%d paths=%d j=%d %.1f Mbit/s", i, paths, j, float64(len(data))*8e-6/time.Since(start).Seconds())
				stop()
				if e := os.Remove(path + ".out"); e != nil {
					t.Fatal(e)
				}
			}
		}
	}
	srv := httptest.NewServer(http.FileServer(http.Dir(filepath.Dir(path))))
	defer srv.Close()
	if exe, e := exec.LookPath("curl"); e == nil {
		start := time.Now()
		if e = exec.Command(exe, "-fsS", "-o", path+".curl", srv.URL+"/blob").Run(); e != nil {
			t.Fatal(e)
		}
		t.Logf("curl %.1f Mbit/s", float64(len(data))*8e-6/time.Since(start).Seconds())
	}
}
