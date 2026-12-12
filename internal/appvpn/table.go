package appvpn

import (
	"net/netip"
	"sync"
	"time"
)

// Stamp — счётчик производительности Windows. События двух слоёв
// доходят независимо, старое закрытие не должно затереть новый сокет.
type Event struct {
	Key
	PID      uint32
	Endpoint uint64
	Stamp    int64
	Closed   bool
}
type flow struct {
	pid          uint32
	endpoint     uint64
	stamp, since int64
	action       Action
	last         time.Time
	iface        Interface
	port         uint16
}

type Table struct {
	BlockDoH bool
	mu       sync.Mutex
	boundary [65536]int64 // Последний bind или закрытие неприсоединённого UDP-сокета.
	addr     netip.Addr
	flows    map[Key]flow
	reverse  map[Key]Key
	next     uint16
	limit    int
}

func NewTable(addr netip.Addr) *Table {
	return &Table{addr: addr, flows: make(map[Key]flow), reverse: make(map[Key]Key), next: 1024, limit: 65536}
}
func (t *Table) translated(k Key, port uint16) Key {
	k.Local = netip.AddrPortFrom(t.addr, port)
	if k.Remote.Port() == 53 && k.Proto == TCP {
		k.Remote = dnsEndpoint
	}
	return k
}
func (t *Table) forget(k Key, f flow) {
	if f.port != 0 {
		delete(t.reverse, t.translated(k, f.port))
	}
	delete(t.flows, k)
}

func (t *Table) stale(k Key, f flow) bool {
	return k.Proto == UDP && f.stamp < t.boundary[k.Local.Port()]
}
func (t *Table) Observe(e Event, action Action, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	k := e.Key
	if k.Proto == UDP {
		port := k.Local.Port()
		if e.Stamp < t.boundary[port] {
			return
		}
		if k.Remote.Port() == 0 {
			// Один UDP-сокет мог отправлять датаграммы многим адресатам.
			// Старое решение для любого из них требует повторной проверки.
			t.boundary[port] = e.Stamp
			return
		}
	}
	f, ok := t.flows[k]
	if ok && t.stale(k, f) {
		t.forget(k, f)
		f, ok = flow{}, false
	}
	if ok && f.stamp > e.Stamp {
		if !e.Closed && f.pid == e.PID && f.action == action && (f.endpoint == e.Endpoint || e.Endpoint == 0) && e.Stamp < f.since {
			f.since = e.Stamp
			t.flows[k] = f
		}
		return
	}
	if e.Closed {
		if ok && (f.pid != e.PID || f.endpoint != 0 && e.Endpoint != 0 && f.endpoint != e.Endpoint) {
			return
		}
		// Сохраняем метку закрытия до запоздавшего события другого слоя.
		action = Drop
	}
	if !ok && len(t.flows) >= t.limit {
		return
	}
	if f.pid != e.PID || f.action != action || f.endpoint != e.Endpoint && f.endpoint != 0 {
		t.forget(k, f)
		f = flow{since: e.Stamp}
	}
	f.pid, f.endpoint, f.stamp, f.action, f.last = e.PID, e.Endpoint, e.Stamp, action, now
	t.flows[k] = f
}

func (t *Table) Sweep(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, f := range t.flows {
		idle := 2 * time.Minute
		if k.Proto == TCP {
			idle = 2 * time.Hour
		}
		if f.action == Drop {
			idle = 5 * time.Second
		}
		if t.stale(k, f) || now.Sub(f.last) >= idle {
			t.forget(k, f)
		}
	}
}

// Lookup не выпускает пакет, который старше владельца порта.
// Для пакетов, захваченных раньше FLOW_ESTABLISHED, допустим более
// ранний SOCKET_CONNECT или сверка владельца по таблице ОС.
func (t *Table) Lookup(k Key, stamp int64) (Action, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	f, ok := t.flows[k]
	if !ok || t.stale(k, f) || (stamp != 0 && f.since > stamp) {
		return Drop, false
	}
	return f.action, true
}

// Outbound повторно сверяет владельца под тем же замком, что и NAT.
// При потере связи или исчерпании таблицы прямого выхода нет.
func (t *Table) Outbound(b []byte, k Key, iface Interface, stamp int64, mtu int, now time.Time) Action {
	t.mu.Lock()
	defer t.mu.Unlock()
	f, ok := t.flows[k]
	if !ok || t.stale(k, f) || stamp != 0 && f.since > stamp {
		return Drop
	}
	f.last = now
	t.flows[k] = f
	if f.action != Tunnel {
		return f.action
	}
	if !k.Local.Addr().Is4() || mtu < 576 {
		return Drop
	}
	switch k.Remote.Port() {
	case 53:
		if k.Proto == UDP {
			return DNS
		}
	case 443:
		if t.BlockDoH && dohAddress(k.Remote.Addr()) {
			return Drop
		}
	case 853, 5353, 5355, 137:
		return Drop
	}
	if len(b) > mtu && (be.Uint16(b[6:])&0x4000 != 0 || b[0] != 0x45) {
		return TooBig
	}
	if f.port == 0 {
		// У двух карт могут совпадать исходный порт и удалённая пара.
		// Обратный ключ включает также протокол и удалённый адрес с портом.
		for range len(t.reverse) + 1 {
			t.next++
			if t.next < 1024 {
				t.next = 1024
			}
			rev := t.translated(k, t.next)
			if _, busy := t.reverse[rev]; busy {
				continue
			}
			t.reverse[rev] = k
			f.port = t.next
			break
		}
		if f.port == 0 {
			return Drop
		}
	}
	f.iface = iface
	t.flows[k] = f
	rewrite(b, netip.AddrPortFrom(t.addr, f.port), false)
	if k.Remote.Port() == 53 {
		rewrite(b, dnsEndpoint, true)
		return DNS
	}
	return Tunnel
}

func (t *Table) Inbound(b []byte, now time.Time) (Interface, bool) {
	return t.inbound(b, now, false)
}
func (t *Table) dnsReply(b []byte, now time.Time) (Interface, bool) {
	return t.inbound(b, now, true)
}
func (t *Table) inbound(b []byte, now time.Time, dns bool) (Interface, bool) {
	packet, ok := Parse(b)
	if !ok || packet.Remote.Addr() != t.addr || (packet.Local == dnsEndpoint && packet.Proto == TCP) != dns {
		return Interface{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	k, ok := t.reverse[Key{packet.Remote, packet.Local, packet.Proto}]
	if !ok {
		return Interface{}, false
	}
	f := t.flows[k]
	if t.stale(k, f) {
		return Interface{}, false
	}
	f.last = now
	t.flows[k] = f
	if dns {
		rewrite(b, k.Remote, false)
	}
	rewrite(b, k.Local, true)
	return f.iface, true
}

// Блокировка адресов для HTTPS и HTTP/3 не разбирает содержимое TLS.
func dohAddress(a netip.Addr) bool {
	switch a.As4() {
	case [4]byte{1, 1, 1, 1}, [4]byte{1, 0, 0, 1}, [4]byte{8, 8, 8, 8}, [4]byte{8, 8, 4, 4}, [4]byte{9, 9, 9, 9}, [4]byte{149, 112, 112, 112}:
		return true
	}
	return false
}
