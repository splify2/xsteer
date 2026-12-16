package desktop

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/splify2/xsteer/client"
	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/service"
	"golang.org/x/net/dns/dnsmessage"
)

// Отдельная модель для экспорта. Здесь нет профиля, произвольных ошибок,
// журнала ОС, имён приложений или содержимого DNS.
type Report struct {
	At           time.Time
	Version      int
	KeyExchange  string
	Certificates []string
	Results      []Result
}

type Result struct {
	Node, Service, Transport, Status   string
	Cipher                             string
	Mask                               uint16
	MTU                                int
	Sent, Received                     int
	RTTms, JitterMs, LossPercent, Mbps float64
	Detail                             string
}

func (r Report) JSON() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }
func (r Report) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "xsteer %d   ·   %s   ·   %s\n", r.Version, r.KeyExchange, r.At.Format(time.RFC3339))
	for _, line := range r.Certificates {
		fmt.Fprintln(&b, line)
	}
	for _, v := range r.Results {
		fmt.Fprintf(&b, "\n%s   %s  %s   %s\n", v.Node, v.Service, strings.ToUpper(v.Transport), v.Status)
		if v.Cipher != "" {
			fmt.Fprintf(&b, "  %s   маска 0x%02x", v.Cipher, v.Mask)
		}
		if v.MTU != 0 {
			fmt.Fprintf(&b, "   MTU %d", v.MTU)
		}
		if v.RTTms > 0 {
			fmt.Fprintf(&b, "   RTT %.2f мс", v.RTTms)
		}
		if v.Sent > 0 {
			fmt.Fprintf(&b, "   ответов %d/%d", v.Received, v.Sent)
			if v.Service == "xtun" {
				fmt.Fprintf(&b, "   без подтверждения %.1f%%", v.LossPercent)
			}
		}
		if v.Service == "xlossless" && v.Sent > 0 {
			fmt.Fprintf(&b, "   джиттер %.2f мс   потери %.1f%%", v.JitterMs, v.LossPercent)
		}
		if v.Mbps > 0 {
			fmt.Fprintf(&b, "   %.2f Мбит/с", v.Mbps)
		}
		if v.Detail != "" {
			fmt.Fprintf(&b, "\n  %s", v.Detail)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func date(sec uint64) string { return time.Unix(int64(sec), 0).UTC().Format(time.RFC3339) }

func (p Profile) Diagnostics() (Report, error) {
	r := Report{At: time.Now().UTC(), Version: 1, KeyExchange: "Noise IK · X25519"}
	c, s, e := p.Open()
	if e != nil {
		return r, e
	}
	defer s.Wipe()
	if !c.Provider {
		return r, nil
	}
	r.Version = 2
	r.KeyExchange += " + ML-KEM-768"
	t := c.Trust
	r.Certificates = append(r.Certificates, fmt.Sprintf("Корень %s   запретов %d", conf.KeyFP(t.Root), len(t.Revoked)))
	for chain := t.Chain; len(chain) >= provider.Size; chain = chain[provider.Size+int(chain[5]):] {
		role := map[byte]string{1: "Устройство", 3: "Администратор", 4: "Промежуточный CA", 5: "Переход CA"}[chain[4]]
		r.Certificates = append(r.Certificates, fmt.Sprintf("%s %s   %s — %s   права 0x%02x", role, conf.KeyFP([32]byte(chain[32:64])), date(binary.BigEndian.Uint64(chain[8:])), date(binary.BigEndian.Uint64(chain[16:])), binary.BigEndian.Uint16(chain[6:])))
	}
	verdict := "Цепочка устройства проверена"
	if len(t.Chain) == 0 {
		verdict = "Требуется регистрация"
	} else if _, e = t.Local(s.Priv, false, provider.Tun, uint64(r.At.Unix())); e != nil {
		verdict = e.Error()
	}
	r.Certificates = append(r.Certificates, verdict)
	return r, nil
}

func status(e error) string {
	var ne net.Error
	switch {
	case e == nil:
		return "Готово"
	case errors.Is(e, service.Pending):
		return "Ожидает одобрения"
	case errors.Is(e, context.Canceled):
		return "Отменено"
	case errors.Is(e, provider.ErrCert):
		return provider.ErrCert.Error()
	case errors.As(e, &ne) && ne.Timeout():
		return "Нет ответа в срок"
	default:
		return "Нет подтверждения от службы"
	}
}

func (v *Result) negotiated(x *channel) {
	v.Transport = x.transport
	v.Cipher = x.Tx.Kind().String()
	v.Mask = x.Channel.Mask
	v.Detail = fmt.Sprintf("Хаб %s до %s", conf.KeyFP(x.Channel.Peer.Key), date(x.Channel.Peer.End))
}

func (v *Result) tun(ctx context.Context, p Profile) error {
	c, s, e := p.Open()
	if e != nil {
		return e
	}
	defer s.Wipe()
	if c.Provider {
		c.Transport = v.Transport
	}
	m, e := client.MeasureStream(ctx, client.Options{Conf: c, Sec: s, AESPreferred: true})
	v.Sent, v.Received = m.Sent, m.Received
	if v.Sent > 0 {
		v.LossPercent = 100 * float64(v.Sent-v.Received) / float64(v.Sent)
	}
	v.RTTms = float64(m.RTT) / 1e6
	v.Mbps = m.UploadMbps
	v.MTU, v.Cipher, v.Mask = m.MTU, m.Cipher, m.Channel.Mask
	v.Detail = "Пробы xtun вверх. Потери IP по потоку определить нельзя"
	if m.Channel.Until != 0 {
		v.Detail += fmt.Sprintf(". Хаб %s до %s", conf.KeyFP(m.Channel.Peer.Key), date(m.Channel.Peer.End))
	}
	return e
}

func question(host string) ([]byte, error) {
	n, e := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
	if e != nil {
		return nil, e
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 414, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	return m.Pack()
}

func (v *Result) dns(ctx context.Context, p Profile, host string) error {
	q, e := question(host)
	if e != nil {
		return e
	}
	x, e := p.connect(ctx, noise.Channel{Mask: provider.DNS}, nil)
	if e != nil {
		return e
	}
	defer x.close()
	v.negotiated(x)
	start := time.Now()
	for i := range 3 {
		binary.BigEndian.PutUint16(q, uint16(i+1))
		v.Sent++
		reply, e := service.Query(x.Session, q)
		if e != nil {
			return e
		}
		v.Received++
		if reply[3]&15 != 0 {
			v.Detail += fmt.Sprintf(". Код DNS %d", reply[3]&15)
			return noise.ErrChannel
		}
	}
	v.RTTms = float64(time.Since(start)) / 3e6
	return nil
}

func ObjectID(s string) ([32]byte, error) {
	b, e := hex.DecodeString(strings.TrimSpace(s))
	if e != nil || len(b) != 32 {
		return [32]byte{}, errors.New("укажите SHA-256 объекта из 64 знаков")
	}
	return [32]byte(b), nil
}

func (v *Result) download(ctx context.Context, p Profile, hash string) error {
	id, e := ObjectID(hash)
	if e != nil {
		return e
	}
	dir, e := os.MkdirTemp("", "xsteer-check-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "check")
	// Прерываем реальный запрос после первого блока и продолжаем с диска.
	x, e := p.connect(ctx, noise.Channel{Mask: provider.Down, Mode: 2}, nil)
	if e != nil {
		return e
	}
	defer x.close()
	v.negotiated(x)
	if e = x.Write(1, 1, binary.BigEndian.AppendUint64(id[:], 0)); e != nil {
		return e
	}
	frame, b, e := x.Read()
	if e != nil || frame.Op != 2 || frame.ID != 1 || len(b) == 0 {
		return noise.ErrChannel
	}
	first := max(1, len(b)/2)
	if e = os.WriteFile(path+".part", b[:first], 0600); e != nil {
		return e
	}
	x.conn.Close()
	start := time.Now()
	if e = p.Download(ctx, id, path); e != nil {
		return e
	}
	st, e := os.Stat(path)
	if e != nil {
		return e
	}
	v.Mbps = float64(st.Size()-int64(first)) * 8 / time.Since(start).Seconds() / 1e6
	v.Detail += fmt.Sprintf(". Докачка с байта %d до %d, SHA-256 совпал", first, st.Size())
	return nil
}

func (v *Result) datagrams(ctx context.Context, p Profile) error {
	x, e := p.connect(ctx, noise.Channel{Mask: provider.Lossless}, nil)
	if e != nil {
		return e
	}
	defer x.close()
	v.negotiated(x)
	d, ok := x.conn.(noise.DatagramConn)
	if !ok {
		return noise.ErrChannel
	}
	keys, e := x.Datagrams()
	if e != nil {
		return e
	}
	defer keys.Close()
	var prev, total, jitter float64
	for i := range 12 {
		b, e := keys.Seal([]byte{byte(i), 0x58, 0x53})
		if e != nil {
			return e
		}
		start := time.Now()
		if e = d.SendDatagram(b); e != nil {
			return e
		}
		v.Sent++
		wait, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		for {
			b, e := d.ReceiveDatagram(wait)
			if e != nil {
				cancel()
				if errors.Is(e, context.DeadlineExceeded) {
					break
				}
				return e
			}
			reply, e := keys.Open(b)
			if e != nil || len(reply) != 3 || reply[0] != byte(i) || reply[1] != 0x58 || reply[2] != 0x53 {
				continue
			}
			ms := float64(time.Since(start)) / 1e6
			if v.Received > 0 {
				jitter += math.Abs(ms - prev)
			}
			prev = ms
			total += ms
			v.Received++
			break
		}
		cancel()
	}
	v.LossPercent = 100 * float64(v.Sent-v.Received) / float64(v.Sent)
	if v.Received == 0 {
		return context.DeadlineExceeded
	}
	v.RTTms = total / float64(v.Received)
	v.JitterMs = jitter / float64(max(1, v.Received-1))
	return nil
}

func (v *Result) link(ctx context.Context, p Profile) error {
	c, s, e := p.Open()
	if e != nil {
		return e
	}
	defer s.Wipe()
	x, e := p.connect(ctx, noise.Channel{Mask: provider.Link, Mode: 1}, nil)
	if e != nil {
		return e
	}
	defer x.close()
	v.negotiated(x)
	_, _, enroll := service.Enroll(x.Session, c.Trust, Public(s), uint64(time.Now().Unix()))
	v.Detail += ". Заявка — " + status(enroll)
	if len(c.Trust.Chain) == 0 {
		return enroll
	}
	next, e := p.Revocations(ctx)
	if e != nil {
		return e
	}
	updated, sec, e := next.Open()
	if e != nil {
		return e
	}
	defer sec.Wipe()
	v.Detail += fmt.Sprintf(". Получено запретов с учётом местных — %d", len(updated.Trust.Revoked))
	if _, e = updated.Trust.Local(sec.Priv, false, provider.Tun, uint64(time.Now().Unix())); e != nil {
		return e
	}
	return enroll
}

// Check не меняет профиль. Список отзыва применяется отдельной командой.
func (p Profile) Check(ctx context.Context, host, hash string, progress func(string)) (Report, error) {
	report, e := p.Diagnostics()
	if e != nil {
		return report, e
	}
	for i, n := range p.Nodes {
		p.Selected = i
		tests := []string{"tcp"}
		if report.Version == 2 {
			tests = append(tests, "quic", "xdns", "xdown", "xlossless", "xlink")
		}
		for _, test := range tests {
			if ctx.Err() != nil {
				return report, ctx.Err()
			}
			if progress != nil {
				progress(n.Endpoint + "   " + test)
			}
			v := Result{Node: n.Endpoint, Service: test}
			step, stop := context.WithTimeout(ctx, 30*time.Second)
			switch test {
			case "tcp", "quic":
				v.Service = "xtun"
				v.Transport = test
				e = v.tun(step, p)
			case "xdns":
				e = v.dns(step, p, host)
			case "xdown":
				if hash == "" {
					v.Status = "Пропущено — нужен SHA-256 публикации"
				} else {
					e = v.download(step, p, hash)
				}
			case "xlossless":
				e = v.datagrams(step, p)
			case "xlink":
				e = v.link(step, p)
			}
			stop()
			if v.Status == "" {
				v.Status = status(e)
			}
			report.Results = append(report.Results, v)
		}
	}
	return report, ctx.Err()
}
