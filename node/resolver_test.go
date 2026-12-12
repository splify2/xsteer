package node

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestResolverConfig(t *testing.T) {
	dir := t.TempDir()
	for raw, want := range map[string]int{"": builtinResolver, "dot": builtinResolver, "0": 0, "5353": 5353, "65536": -2} {
		t.Setenv("XNODE_RESOLVER", raw)
		cfg, e := LoadConfig(dir)
		if want == -2 && e == nil || want != -2 && (e != nil || cfg.Resolver != want) {
			t.Fatalf("resolver %q = %d, %v", raw, cfg.Resolver, e)
		}
	}
}

func TestResolverTLS(t *testing.T) {
	// Изолированный сертификат с IP SAN для петли.
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	l, e := tls.Listen("tcp4", "127.0.0.1:0", fixture.TLS.Clone())
	if e != nil {
		t.Fatal(e)
	}
	var hits atomic.Int32
	server := &dns.Server{Listener: l, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		hits.Add(1)
		r := new(dns.Msg).SetReply(q)
		r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 123)}}
		w.WriteMsg(r)
	})}
	go server.ActivateAndServe()
	defer server.Shutdown()
	f := newForwarder()
	f.roots = x509.NewCertPool()
	f.roots.AddCert(fixture.Certificate())
	addr := l.Addr().String()
	f.servers = []upstream{{addr, "wrong.example"}, {addr, "127.0.0.1"}}
	ctx, cancel := context.WithCancel(t.Context())
	sock, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		cancel()
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- f.serve(ctx, sock) }()
	defer func() { cancel(); sock.Close(); <-done }()
	q := new(dns.Msg).SetQuestion("example.org.", dns.TypeA)
	q.SetEdns0(1232, false)
	for range 2 {
		q.Id++
		r, _, err := new(dns.Client).Exchange(q, sock.LocalAddr().String())
		if err != nil || r.Id != q.Id || r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
			t.Fatal(err, r)
		}
	}
	if hits.Load() != 1 {
		t.Fatal("не применён кэш", hits.Load())
	}
	b, _ := q.Pack()
	if r := f.lookup(string(b[2:]), 5, time.Now().Add(10*time.Second)); r == nil || r.Answer[0].Header().Ttl > 50 {
		t.Fatal("TTL", r)
	}
	if f.lookup(string(b[2:]), 5, time.Now().Add(time.Minute)) != nil {
		t.Fatal("просроченный ответ")
	}
	q.SetQuestion("aa.example.XST.", dns.TypeA)
	b, _ = q.Pack()
	if f.resolve(ctx, b) != nil || hits.Load() != 1 {
		t.Fatal("внутреннее имя попало наружу")
	}
	f.servers = f.servers[:1]
	q.SetQuestion("other.org.", dns.TypeA)
	b, _ = q.Pack()
	var failed dns.Msg
	if failed.Unpack(f.resolve(ctx, b)) != nil || failed.Rcode != dns.RcodeServerFailure || hits.Load() != 1 {
		t.Fatal("непроверенный сертификат")
	}
}
