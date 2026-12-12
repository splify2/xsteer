package service

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestProxy(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "10.0.0.7", "169.254.169.254", "::1", "fc00::1", "100.65.1.1", "224.0.0.1", "192.168.1.1"} {
		if public(netip.MustParseAddr(ip)) {
			t.Fatal(ip)
		}
	}
	for _, u := range []string{"file:///foo", "http://user@a", "https://a:83", "http://"} {
		if _, e := externalURL(u); e == nil {
			t.Fatal(u)
		}
	}
	var p Proxy
	if !p.admit([32]byte{}, time.Now()) || p.admit([32]byte{}, time.Now()) {
		t.Fatal("лимит")
	}
	data := bytes.Repeat([]byte("abcd"), 256<<10)
	var count atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", "\"v1\"")
		if r.Header.Get("Range") != "" {
			count.Add(1)
		}
		http.ServeContent(w, r, "file", time.Time{}, bytes.NewReader(data))
	}))
	defer srv.Close()
	f, e := os.CreateTemp(t.TempDir(), "")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if _, e = fetchURL(t.Context(), "http://127.0.0.1", f); e == nil {
		t.Fatal("приватный адрес")
	}
	n, e := ranges(t.Context(), srv.Client(), srv.URL, f)
	b, err := os.ReadFile(f.Name())
	if e != nil || err != nil || n != int64(len(data)) || !bytes.Equal(b, data) || count.Load() != 4 {
		t.Fatal(e, err, n, count.Load())
	}
}
