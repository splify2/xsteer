package hub

import (
	"container/list"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	helloTimeout     = 3 * time.Second
	handshakeTimeout = 6 * time.Second
	// relaxedTimeout — срок рукопожатия (TCP и QUIC) вне режима нагрузки, от первой записи клиента.
	// Мобильная сеть с RTT 240–300 мс и повторами передачи не укладывает TCP+TLS+IK с ML-KEM
	// в 6 с; строгий срок нужен только под нагрузкой, где своих пропускает жетон.
	relaxedTimeout = 15 * time.Second
	quicTimeout    = 4 * time.Second
	sourceLimit    = 12 // C-клиент при переподключении: 4 пути xtun + 1 замена ключей, xlink, dns/down/lossless, до 3 проб
	sourceHistory  = 4096
	tokenCost      = time.Second / 10
	burst          = 20 * tokenCost
)

// На малых машинах оставляем место под рабочие сессии. Верхняя граница
// ограничивает также стоимость прохода по пулу при вытеснении.
func pendingLimit(cpus int, memory int64) int {
	return max(16, min(32+16*cpus, int(min(512, memory/(8<<20)))))
}

func admissionMemory() int64 {
	limit := debug.SetMemoryLimit(-1)
	if runtime.GOOS != "linux" {
		return limit
	}
	read := func(name string) string { b, _ := os.ReadFile(name); return strings.TrimSpace(string(b)) }
	if fields := strings.Fields(read("/proc/meminfo")); len(fields) > 1 && fields[0] == "MemTotal:" {
		if kb, e := strconv.ParseInt(fields[1], 10, 64); e == nil {
			limit = min(limit, kb<<10)
		}
	}
	apply := func(path string) {
		if n, e := strconv.ParseInt(read(path), 10, 64); e == nil && n > 0 {
			limit = min(limit, n)
		}
	}
	const root = "/sys/fs/cgroup"
	apply(root + "/memory/memory.limit_in_bytes")
	apply(root + "/memory.max")
	for _, line := range strings.Split(read("/proc/self/cgroup"), "\n") {
		if path, ok := strings.CutPrefix(line, "0::/"); ok {
			for dir := filepath.Clean("/" + path); dir != "/"; dir = filepath.Dir(dir) {
				apply(filepath.Join(root, dir, "memory.max"))
			}
		}
	}
	return limit
}

func remoteIP(a net.Addr) netip.Addr {
	switch addr := a.(type) {
	case *net.TCPAddr:
		return addr.AddrPort().Addr().Unmap().WithZone("")
	case *net.UDPAddr:
		return addr.AddrPort().Addr().Unmap().WithZone("")
	}
	if ap, e := netip.ParseAddrPort(a.String()); e == nil {
		return ap.Addr().Unmap().WithZone("")
	}
	return netip.Addr{}
}

func sourceKey(ip netip.Addr) netip.Addr {
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	return ip
}

// AdmissionStats передаётся в heartbeat ноды. Первая строка — текущая
// занятость и лимит, остальные — счётчики с момента запуска.
// InvalidToken — отказ в приоритете, обычный вход остаётся возможным.
type AdmissionStats struct {
	Limit, Pending, Checking, Priority   int
	Pool, Address, Timeout, InvalidToken uint64
	Evicted, Retry, Promoted             uint64
}

type admission struct {
	once     sync.Once
	watch    sync.Once
	mu       sync.Mutex
	stats    AdmissionStats
	sources  map[netip.Addr]*source
	idle     list.List
	regular  map[*handshake]struct{}
	nodes    map[netip.Addr]bool
	nodesEnd uint64
}

type source struct {
	key                         netip.Addr
	idle                        *list.Element
	normal                      handshakeBucket
	knownUntil                  time.Time
	pending, checking, priority int
}

// Кредит измеряем временем, один жетон за 100 мс. Все операции
// выполняются под замком пула, в том числе возврат после аутентификации.
type handshakeBucket struct {
	last   time.Time
	credit time.Duration
}

func (b *handshakeBucket) take(now time.Time) bool {
	if b.last.IsZero() {
		b.credit = burst
		b.last = now
	} else if now.After(b.last) {
		b.credit = min(burst, b.credit+min(burst, now.Sub(b.last)))
		b.last = now
	}
	if b.credit < tokenCost {
		return false
	}
	b.credit -= tokenCost
	return true
}

type lane byte

const (
	regular lane = iota
	checking
	priority
	finished
)

type handshake struct {
	pool                 *admission
	src                  *source
	ip                   netip.Addr
	start, deadline, end time.Time
	lane                 lane
	valid, charged       bool
	abort                func()
	timer                *time.Timer
}

// Методы, меняющие состав пула, синхронизированы с выдачей сессии.
// Закрывать сокеты под замком нельзя, в частности из quic.ConnContext.
func (h *Hub) pool() *admission {
	a := &h.admission
	a.once.Do(func() {
		a.stats.Limit = pendingLimit(runtime.GOMAXPROCS(0), admissionMemory())
		a.sources = make(map[netip.Addr]*source)
		a.regular = make(map[*handshake]struct{})
	})
	return a
}

func (a *admission) snapshot() AdmissionStats {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.stats
}

// Каталог проверяем до старта слушателей и обновляем вне Accept и
// ConnContext. Чтение файла и блокировка панели не задерживают приём.
func (h *Hub) watchAdmissionDirectory(ctx context.Context) {
	if !h.opt.Conf.Provider || h.opt.Policy == nil && h.opt.Conf.ServiceDir == "" {
		return
	}
	a := h.pool()
	a.watch.Do(func() {
		refresh := func() {
			d, _ := h.directory(h.pathTrust())
			nodes := make(map[netip.Addr]bool, len(d.Nodes))
			for _, n := range d.Nodes {
				nodes[n.Addr.Addr()] = true
			}
			a.mu.Lock()
			a.nodes, a.nodesEnd = nodes, d.End
			a.mu.Unlock()
		}
		refresh()
		h.wg.Go(func() {
			tick := time.NewTicker(time.Second)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
					refresh()
				}
			}
		})
	})
}

// loaded вызывается под mu. Резервные места не входят в общий пул.
func (a *admission) loaded() bool {
	return a.stats.Pending*2 > a.stats.Limit
}

// Исключение действует только для полного внешнего IP из действующего каталога.
func (a *admission) member(ip netip.Addr, now time.Time) bool {
	return a.nodes[ip] && uint64(now.Unix()) < a.nodesEnd
}

func (a *admission) retry() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.loaded() {
		return false
	}
	a.stats.Retry++
	return true
}

func (a *admission) rejectFull() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stats.Pool++
}

// В истории только неактивные адреса. Поток новых адресов не может
// вытеснить запись с живым рукопожатием или раздувать таблицу.
func (a *admission) source(ip netip.Addr) *source {
	key := sourceKey(ip)
	s := a.sources[key]
	if s == nil {
		s = &source{key: key}
		a.sources[key] = s
	} else if s.idle != nil {
		a.idle.Remove(s.idle)
		s.idle = nil
	}
	return s
}

func (a *admission) park(s *source) {
	if s.pending+s.checking+s.priority != 0 {
		return
	}
	s.idle = a.idle.PushBack(s)
	if a.idle.Len() > sourceHistory {
		old := a.idle.Remove(a.idle.Front()).(*source)
		delete(a.sources, old.key)
	}
}

func (p *handshake) remove() {
	a, s := p.pool, p.src
	switch p.lane {
	case regular:
		delete(a.regular, p)
		a.stats.Pending--
		s.pending--
	case checking:
		a.stats.Checking--
		s.checking--
	case priority:
		a.stats.Priority--
		s.priority--
	}
}

func (p *handshake) retire() {
	p.remove()
	p.pool.park(p.src)
	p.lane = finished
	p.timer.Stop()
	p.abort = nil
}

// До выдачи quic.Conn библиотека сама ограничивает TLS по времени.
// Закрыть такое соединение ещё нельзя, выбираем среди доступных.
func (a *admission) victim() *handshake {
	// У группы за NAT несколько первых записей часто приходят подряд.
	// Если есть зависшие соединения, даём новой группе время на первый обмен.
	now := time.Now()
	cutoff := now.Add(-250 * time.Millisecond)
	var oldest *handshake
	var busiest int
	for p := range a.regular {
		if p.abort == nil {
			continue
		}
		// В общем пуле узел и обладатель жетона по-прежнему могут
		// уступить место из-за задержки, но не из-за соседей за NAT.
		count := p.src.pending
		if p.valid || a.member(p.ip, now) {
			count = 0
		}
		if oldest != nil {
			slow, wasSlow := p.start.Before(cutoff), oldest.start.Before(cutoff)
			switch {
			case slow != wasSlow:
				if !slow {
					continue
				}
			case count != busiest:
				if count < busiest {
					continue
				}
			default:
				if !p.start.Before(oldest.start) {
					continue
				}
			}
		}
		oldest, busiest = p, count
	}
	return oldest
}

func (a *admission) insert(p *handshake) bool {
	var v *handshake
	if a.stats.Pending >= a.stats.Limit {
		v = a.victim()
		if v == nil {
			a.stats.Pool++
			return false
		}
	}
	p.src.pending++
	if v != nil {
		closeOld := v.abort
		v.retire()
		a.stats.Pool++
		a.stats.Evicted++
		go closeOld()
	}
	if p.lane == checking {
		p.remove()
	}
	p.lane = regular
	a.regular[p] = struct{}{}
	a.stats.Pending++
	return true
}

func (h *Hub) reserveHandshake(ip netip.Addr, start time.Time, quic bool, abort func()) *handshake {
	a := h.pool()
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.source(ip)
	p := &handshake{pool: a, src: s, ip: ip, start: start, abort: abort, deadline: start.Add(helloTimeout), end: start.Add(handshakeTimeout)}
	if quic {
		p.end = start.Add(quicTimeout)
	}
	// До половины пула даже большой всплеск за NAT не тратит ведро.
	limited := a.loaded() && ip.IsValid() && !a.member(ip, start)
	over := limited && (s.pending+s.checking >= sourceLimit || !s.normal.take(start))
	p.charged = limited && !over
	// Жетон виден только в msg1. Знакомым адресам даём резерв сразу,
	// остальным в режиме провайдера — при превышении квоты. Так жетон
	// работает и после перезапуска или вытеснения адреса из истории.
	provider := h.opt.Conf != nil && h.opt.Conf.Provider
	check := limited && (start.Before(s.knownUntil) || over && provider)
	switch {
	case check && a.stats.Checking < a.stats.Limit/4:
		p.lane = checking
		s.checking++
		a.stats.Checking++
	case over:
		if check {
			a.stats.Pool++
		} else {
			a.stats.Address++
		}
		a.park(s)
		return nil
	case !a.insert(p):
		a.park(s)
		return nil
	}
	p.timer = time.AfterFunc(time.Until(p.deadline), p.expire)
	return p
}

func (h *Hub) reserveTCP(nc net.Conn, start time.Time) *handshake {
	raw := nc
	if tc, ok := nc.(*tls.Conn); ok {
		raw = tc.NetConn()
	}
	return h.reserveHandshake(remoteIP(nc.RemoteAddr()), start, false, func() { raw.Close() })
}

func (p *handshake) attach(abort func()) bool {
	p.pool.mu.Lock()
	defer p.pool.mu.Unlock()
	if p.lane == finished {
		return false
	}
	p.abort = abort
	return true
}

func (p *handshake) expire() {
	a := p.pool
	a.mu.Lock()
	if p.lane == finished {
		a.mu.Unlock()
		return
	}
	if left := time.Until(p.deadline); left > 0 {
		p.timer.Reset(left)
		a.mu.Unlock()
		return
	}
	abort := p.abort
	a.stats.Timeout++
	p.retire()
	a.mu.Unlock()
	if abort != nil {
		abort()
	}
}

// Под нагрузкой срок отсчитывается от accept (QUIC — от Initial), без перезапуска
// при открытии потока, поступлении заголовка или смене ключей. Вне нагрузки срок
// после первой записи — relaxedTimeout от неё (и для TCP, и для QUIC: клиент C ждёт
// ответа на IK 4 с уже после открытия потока).
func (p *handshake) hello() bool {
	p.pool.mu.Lock()
	defer p.pool.mu.Unlock()
	now := time.Now()
	if p.lane == finished || !now.Before(p.deadline) {
		return false
	}
	if !p.pool.loaded() {
		p.end = now.Add(relaxedTimeout)
	}
	p.deadline = p.end
	return true
}

func (p *handshake) admit(offered, valid bool) bool {
	a, s := p.pool, p.src
	a.mu.Lock()
	defer a.mu.Unlock()
	if p.lane == finished {
		return false
	}
	p.valid = valid
	if offered && !valid {
		a.stats.InvalidToken++
	}
	if valid && (a.loaded() || p.lane == checking) && a.stats.Priority < a.stats.Limit/4 {
		p.remove()
		p.lane = priority
		a.stats.Priority++
		a.stats.Promoted++
		s.priority++
	}
	if p.lane == checking {
		// Полный приоритетный резерв не отменяет действительный жетон.
		// Если нагрузка уже спала, обычное место доступно и без жетона.
		if !valid && !p.charged && a.loaded() && !a.member(p.ip, time.Now()) {
			a.stats.Address++
			p.retire()
			return false
		}
		if !a.insert(p) {
			p.retire()
			return false
		}
	}
	return true
}

func (p *handshake) quicClosed(ctx context.Context) {
	var ne net.Error
	if errors.As(context.Cause(ctx), &ne) && ne.Timeout() {
		p.pool.mu.Lock()
		defer p.pool.mu.Unlock()
		if p.lane != finished {
			p.pool.stats.Timeout++
			p.retire()
		}
		return
	}
	p.release()
}

func (p *handshake) release() bool { return p.finish(false) }
func (p *handshake) finish(authenticated bool) bool {
	a := p.pool
	a.mu.Lock()
	defer a.mu.Unlock()
	if p.lane == finished {
		return false
	}
	ok := time.Now().Before(p.deadline)
	if !ok {
		a.stats.Timeout++
	} else if authenticated {
		s := p.src
		s.knownUntil = time.Now().Add(10 * time.Minute)
		if p.charged {
			// За CGNAT успешный вход стоит половину жетона, подтверждённый
			// повторный вход возвращает весь расход. Обрыв ничего не возвращает.
			refund := tokenCost / 2
			if p.valid {
				refund = tokenCost
			}
			s.normal.credit = min(burst, s.normal.credit+refund)
		}
	}
	p.retire()
	return ok
}

// Нельзя брать блокировку панели в Accept или в обработчике Initial.
func (a *admission) report(ctx context.Context, observe func(AdmissionStats)) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		observe(a.snapshot())
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
