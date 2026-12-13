package node

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/splify2/xsteer/service"
)

const builtinResolver = -1

type upstream struct{ address, name string }
type cachedReply struct {
	msg *dns.Msg
	at  time.Time
	ttl uint32
}

type forwarder struct {
	servers []upstream
	roots   *x509.CertPool
	mu      sync.Mutex
	cache   map[string]cachedReply
}

func newForwarder() *forwarder {
	return &forwarder{servers: []upstream{{"1.1.1.1:853", "cloudflare-dns.com"}, {"9.9.9.9:853", "dns.quad9.net"}}, cache: make(map[string]cachedReply)}
}

// Для кэша важен весь исходный вопрос, включая флаги, регистр и EDNS.
// Не разделяем между клиентами ответы с cookie и другими расширениями.
func (f *forwarder) remember(key string, r *dns.Msg, at time.Time) {
	if r.Rcode != dns.RcodeSuccess || r.Truncated || len(r.Answer) == 0 || len(r.Ns) != 0 {
		return
	}
	for _, rr := range r.Extra {
		if opt, ok := rr.(*dns.OPT); !ok || len(opt.Option) > 0 {
			return
		}
	}
	ttl := uint32(300)
	for _, rr := range r.Answer {
		ttl = min(ttl, rr.Header().Ttl)
	}
	if ttl == 0 {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.cache) >= 1024 {
		clear(f.cache)
	}
	f.cache[key] = cachedReply{r.Copy(), at, ttl}
}

func (f *forwarder) lookup(key string, id uint16, now time.Time) *dns.Msg {
	f.mu.Lock()
	defer f.mu.Unlock()
	item, ok := f.cache[key]
	if !ok {
		return nil
	}
	age := now.Sub(item.at)
	if age >= time.Duration(item.ttl)*time.Second {
		delete(f.cache, key)
		return nil
	}
	r := item.msg.Copy()
	r.Id = id
	for _, rr := range r.Answer {
		rr.Header().Ttl -= uint32(age / time.Second)
	}
	return r
}

func (f *forwarder) resolve(ctx context.Context, raw []byte) []byte {
	var q dns.Msg
	if service.Question(raw) == 0 || q.Unpack(raw) != nil || len(q.Question) != 1 || q.IsTsig() != nil {
		return nil
	}
	question := q.Question[0]
	if dns.IsSubDomain("xst.", strings.ToLower(question.Name)) {
		return nil
	}
	key := string(raw[2:])
	if r := f.lookup(key, q.Id, time.Now()); r != nil {
		out, _ := r.Pack()
		return out
	}
	for _, server := range f.servers {
		// Весь обмен вместе с резервной попыткой укладывается в 2 с ServeZoneAt.
		attempt, cancel := context.WithTimeout(ctx, 850*time.Millisecond)
		client := dns.Client{Net: "tcp-tls", TLSConfig: &tls.Config{ServerName: server.name, RootCAs: f.roots, MinVersion: tls.VersionTLS12}}
		r, _, err := client.ExchangeContext(attempt, &q, server.address)
		cancel()
		if err != nil || !r.Response || r.Opcode != dns.OpcodeQuery || r.Id != q.Id || len(r.Question) != 1 || r.Question[0] != question || r.Rcode == dns.RcodeServerFailure || r.IsTsig() != nil {
			continue
		}
		r.Compress = true
		r.Truncate(4096)
		out, err := r.Pack()
		if err != nil || !service.Answer(raw, out) {
			continue
		}
		f.remember(key, r, time.Now())
		return out
	}
	r := new(dns.Msg).SetRcode(&q, dns.RcodeServerFailure)
	out, _ := r.Pack()
	return out
}

// Для хаба сохраняется обычный локальный UDP-интерфейс xdns. Случайный
// свободный порт на петле не занимает 53 и не публикуется в сети хоста.
func (f *forwarder) serve(ctx context.Context, conn *net.UDPConn) error {
	slots := make(chan struct{}, 32)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		var buf [4097]byte
		n, addr, err := conn.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			return err
		}
		if n > 4096 || !addr.Addr().IsLoopback() {
			continue
		}
		select {
		case slots <- struct{}{}:
			wg.Go(func() {
				defer func() { <-slots }()
				if reply := f.resolve(ctx, buf[:n]); len(reply) > 0 {
					conn.WriteToUDPAddrPort(reply, addr)
				}
			})
		default:
		}
	}
}
