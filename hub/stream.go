package hub

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/internal/qos"
	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/service"
	"github.com/splify2/xsteer/transport"
	"github.com/splify2/xsteer/wire"
	"github.com/splify2/xsteer/xlink"
)

// Режим потока на хабе: слушающий сокет ядра вместо поддельного TCP.
//
// ПОЧЕМУ ОТДЕЛЬНЫЙ ПОРТ, А НЕ ТОТ ЖЕ. Слушающий сокет ядра отвечает SYN-ACK всякому, кто
// постучится, — включая пиров, которые ведут ПОДДЕЛЬНЫЙ TCP. Тогда на один их SYN приходит два
// ответа с разными начальными номерами, и сессия рассыпается. Поэтому режимы живут на разных
// портах; какой из них поставить на :443, решает оператор (поток выглядит настоящим TLS полнее,
// поддельный TCP экономит повторы).
//
// Что даёт слушающий сокет сверх облика: защиту от потока SYN обеспечивает ядро (syncookies), а
// проксирование неопознанных к сайту-прикрытию перестаёт зависеть от отсутствия повторных передач —
// та единственная дырка в защите от зондирования, которую пришлось назвать неустранимой.

// streamIdle — после какой тишины сессия потока считается мёртвой. Значение то же, что у поддельного
// TCP (IdleMS): половины протокола обязаны сходиться в том, когда пир считается пропавшим. Живому
// соединению этот срок недостижим с запасом в девяносто раз — пир присылает пробу живости каждые
// streamProbeMS, то есть раз в две секунды. Переменная, а не константа, только затем, чтобы стенду
// не приходилось ждать три минуты.
var streamIdle = time.Duration(IdleMS) * time.Millisecond

// streamMax — сколько соединений потока хаб держит одновременно.
//
// Предел обязателен, а не «на всякий случай»: соединение занимает горутину и приёмный буфер до
// окончания рукопожатия, и НИЧЕГО из этого не требует, чтобы стучащийся был
// описанным пиром — порт публичный по построению. Без предела объём занятой памяти и число
// занятых дескрипторов выбирал бы тот, кто стучится.
//
// Число то же, что у таблицы сессий (SessTotal), и по той же причине: законная звезда — 32 пира
// по 4 соединения, то есть 128, — входит в него с двойным запасом на переподключение без
// разрыва. Отказать законному пиру этот предел поэтому не может.
//
// Переменная, а не константа, только затем, чтобы стенду не требовалось 256 соединений.
var streamMax int64 = SessTotal

func (h *Hub) streamLimit() int64 {
	if h.opt.Policy != nil {
		return DeviceSlots
	}
	return streamMax
}

// Для потока последнее свидетельство жизни — входящая запись или
// DATAGRAM с верным тегом. У сырого транспорта свой сторож.
const streamSilentMS = 3 * wire.StreamProbeMS

func (s *session) reachable(now int64) bool {
	return s.st == nil || !s.st.Expired() && now-s.lastAuth.Load() < streamSilentMS
}

// Даже при остановившемся Write освобождаем слот для переподключения.
// Таймер переустанавливается раз за интервал тишины, не на каждом ACK.
func (s *session) watchSilence(ctx context.Context) {
	timer := time.NewTimer(streamSilentMS * time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			left := streamSilentMS - (nowMS() - s.lastAuth.Load())
			if left <= 0 {
				return
			}
			timer.Reset(time.Duration(left) * time.Millisecond)
		}
	}
}

// streamAcceptPause — пауза после НЕУДАЧНОГО accept. Нужна, чтобы цикл не крутился на полной
// скорости, пока причина не пройдёт: кончившиеся дескрипторы освобождаются не мгновенно.
var streamAcceptPause = 20 * time.Millisecond

// streamListen поднимает слушателя и обслуживает соединения до отмены контекста.
func (h *Hub) streamListen(ctx context.Context, port int) error {
	h.watchAdmissionDirectory(ctx)
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return fmt.Errorf("слушатель потока на :%d: %w", port, err)
	}
	h.logf("слушаю настоящий TCP :%d (режим потока)", port)
	return h.streamServe(ctx, h.carrier.WrapTCP(ln))
}

// streamServe принимает соединения с готового слушателя. Отдельно от streamListen затем, чтобы
// стенд мог подставить свой: ни ошибку accept, ни исчерпание дескрипторов настоящим сокетом не
// воспроизвести.
func (h *Hub) streamServe(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for ctx.Err() == nil {
		nc, err := ln.Accept()
		if err != nil {
			// РАЗЛИЧАТЬ «СЛУШАТЕЛЬ ЗАКРЫТ» И «НЕ ВЫШЛО ПРИНЯТЬ ЭТОГО». Прежде здесь стоял
			// `return err` на любую ошибку, то есть слушатель умирал НАВСЕГДА от чего угодно:
			// кончились дескрипторы процесса, соединение отвалилось между SYN и accept
			// (ECONNABORTED), ядро вернуло EMFILE под потоком. Хаб при этом оставался жив,
			// поддельный TCP работал, а половина потока молча перестала принимать — и снаружи
			// это выглядит как беда сети, потому что ни в журнале, ни в состоянии следа нет.
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			if ok, held := h.rlAccept.Allow(nowMS(), wire.LogEveryMS); ok {
				h.logf("слушатель потока: принять не удалось (%v) — продолжаю принимать%s",
					err, wire.HeldSuffix(held))
			}
			time.Sleep(streamAcceptPause)
			continue
		}
		start := time.Now()
		// Место под соединение занимается ДО горутины: иначе предел проверялся бы уже после
		// того, как горутина и буферы созданы, то есть не проверялся бы вовсе.
		if h.streamLive.Add(1) > h.streamLimit() {
			h.streamLive.Add(-1)
			h.pool().rejectFull()
			if ok, held := h.rlStream.Allow(nowMS(), wire.LogEveryMS); ok {
				h.logf("соединений потока больше %d одновременно — этому отказываю%s",
					h.streamLimit(), wire.HeldSuffix(held))
			}
			nc.Close()
			continue
		}
		p := h.reserveTCP(nc, start)
		if p == nil {
			h.streamLive.Add(-1)
			nc.Close()
			continue
		}
		// Соединение потока учитывается в общем счётчике горутин, а не живёт само по себе: его
		// обработчик пишет пакеты В УСТРОЙСТВО (onFrame), и завершение обязано дождаться его
		// прежде, чем закрыть дескриптор устройства (I-109). Add здесь безопасен: сама
		// streamServe тоже в счётчике и держит его больше нуля, пока принимает соединения.
		h.wg.Add(1)
		go func() {
			defer h.wg.Done()
			defer h.streamLive.Add(-1)
			h.serveStream(ctx, nc, p, 0)
		}()
	}
	return ctx.Err()
}

// streamStranger — ответ тому, кто постучался на порт потока и своим не оказался.
//
// ЗАЧЕМ ЭТО ЗДЕСЬ. Ключ Decoy читала только половина поддельного TCP (onStranger живёт в
// worker.handshake), а поток отвечал одним и тем же оповещением на всех четырёх развилках. При
// этом Hub.Run печатает при подъёме «неопознанным: <describe>» независимо от того, поднят ли
// поддельный TCP: с --stream-only --decoy proxy хаб говорил «отдавать настоящему серверу X» и не
// отдавал никого никому. Оператор, выбравший proxy ради защиты от активного зондирования, получал
// alert — то самое поведение, про которое в шапке decoy.go написано, что оно отличимо от
// настоящего сервера с сертификатом.
//
// hello — присланное ЦЕЛИКОМ, чтобы прикрытие получило ровно то, что прислал прибор. nil означает
// «присланного у нас нет», и тогда проксировать нечего.
func (h *Hub) streamStranger(nc net.Conn, hello []byte) {
	h.stats.strangers.Add(1)
	if h.opt.Conf.TLSCertFile != "" || h.opt.Conf.GetCertificate != nil {
		// Это уже расшифрованный поток: закрываем, ничего не пересылая.
		return
	}
	switch h.opt.Decoy.Mode {
	case "silent":
		// Не отвечать вовсе: закрытие даст FIN, и это всё, что прибор увидит.
	case "reset":
		// RST вместо FIN. Единственный способ послать его из Go — закрыть сокет с нулевым
		// linger; на паре net.Pipe в стенде этого нет, и там режим неотличим от silent.
		if tc, ok := nc.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
	case "proxy":
		if h.streamProxy(nc, hello) {
			return
		}
		// Не вышло отдать настоящему серверу (нет назначения, кончились места, прикрытие не
		// ответило) — отвечаем как alert. Молчание здесь сообщало бы прибору больше: порт,
		// который завершил рукопожатие TCP и замолчал, в интернете почти не встречается.
		_, _ = nc.Write(noise.Alert())
	default:
		_, _ = nc.Write(noise.Alert())
	}
}

// streamProxy отдаёт соединение настоящему серверу и переливает байты в обе стороны. Возвращает
// true, если перелив состоялся.
//
// В ПОТОКЕ ЭТО ПРОЩЕ И ЛУЧШЕ, ЧЕМ В ПОДДЕЛЬНОМ TCP. У той половины оговорка названа прямо в шапке
// decoy.go: свой поддельный TCP не делает повторных передач, и потерянный сегмент рукопожатия TLS
// для прибора выглядит зависшим соединением. Здесь обе стороны — настоящие сокеты ядра, повторы
// делает стек, и этой оговорки нет вовсе: прибор получает подлинный ServerHello, подлинный
// сертификат и подлинную страницу.
func (h *Hub) streamProxy(nc net.Conn, hello []byte) bool {
	if len(hello) == 0 {
		return false
	}
	dest := h.decoyDestFor(hello)
	if dest == "" {
		return false
	}
	// Предел общий с половиной поддельного TCP, и это не экономия на счётчике: место занимает
	// сокет к САЙТУ-ПРИКРЫТИЮ, а он один на обе половины. Два независимых предела по 32 означали
	// бы 64 одновременных соединения к прикрытию, то есть предел, которого никто не назначал.
	if h.decoyLive.Add(1) > decoyMax {
		h.decoyLive.Add(-1)
		if ok, held := h.rlStream.Allow(nowMS(), wire.LogEveryMS); ok {
			h.logf("неопознанных больше %d одновременно — этому отказываю%s", decoyMax,
				wire.HeldSuffix(held))
		}
		return false
	}
	defer h.decoyLive.Add(-1)

	timeout := h.opt.Decoy.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	up, err := net.DialTimeout("tcp", dest, timeout)
	if err != nil {
		if ok, held := h.rlStream.Allow(nowMS(), wire.LogEveryMS); ok {
			h.logf("прикрытие %s не отвечает (%v)%s", dest, err, wire.HeldSuffix(held))
		}
		return false
	}
	defer up.Close()
	// Присланное уходит ЦЕЛИКОМ и БЕЗ ПРАВОК: прикрытие обязано увидеть тот же ClientHello,
	// который прислал прибор, иначе оно ответит ошибкой, и прибор увидит не подлинный сертификат,
	// а разрыв (эта же мысль — и та же ошибка — записана у половины поддельного TCP, I-086).
	_ = up.SetDeadline(time.Now().Add(timeout))
	if _, err := up.Write(hello); err != nil {
		return false
	}
	_ = up.SetDeadline(time.Time{})
	// Срок рукопожатия снимается: дальше это обычный разговор двух настоящих сокетов, и
	// граница в шесть секунд оборвала бы его на середине страницы.
	_ = nc.SetDeadline(time.Time{})

	// Перелив в обе стороны с порогом простоя. Порог тот же, что у половины поддельного TCP
	// (proxyDown, 30 с): без него один прибор держал бы сокет к прикрытию столько, сколько
	// захочет, — а место в пределе одно на обе половины.
	var wg sync.WaitGroup
	wg.Add(2)
	relay := func(dst, src net.Conn) {
		defer wg.Done()
		_ = src.SetReadDeadline(time.Now().Add(decoyIdle))
		buf := make([]byte, 32*1024)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
				_ = src.SetReadDeadline(time.Now().Add(decoyIdle))
			}
			if err != nil {
				break
			}
		}
		// Обрыв одной половины закрывает обе: иначе вторая дорожка ждала бы своего порога
		// простоя, а прибор видел бы открытый порт, который молчит, — ровно тот признак, ради
		// устранения которого дорожка и заведена (тот же урок, что у proxyDown).
		_ = dst.Close()
		_ = src.Close()
	}
	go relay(up, nc)
	go relay(nc, up)
	wg.Wait()
	return true
}

// decoyIdle — после какой тишины перелив к прикрытию считается законченным. Число то же, что у
// половины поддельного TCP (proxyDown).
const decoyIdle = 30 * time.Second

// streamConn обслуживает одно соединение: рукопожатие, потом данные.
func (h *Hub) streamConn(ctx context.Context, nc net.Conn) {
	h.streamInner(ctx, nc, 0)
}

func (h *Hub) streamInner(ctx context.Context, nc net.Conn, outerUntil uint64) {
	p := h.reserveTCP(nc, time.Now())
	if p == nil {
		nc.Close()
		return
	}
	h.serveStream(ctx, nc, p, outerUntil)
}

func (h *Hub) serveStream(ctx context.Context, nc net.Conn, p *handshake, outerUntil uint64) {
	defer nc.Close()
	defer p.release()
	stopConn := context.AfterFunc(ctx, func() { nc.Close() })
	defer stopConn()
	if tc, ok := nc.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		// Буферы, как и у пира, оставлены автоподстройке — см. шапку wire/stream.go: пришпиленный
		// setsockopt резал приёмный буфер хаба до 416 КБ, то есть до 47 Мбит/с на 72 мс задержки.
	}
	peerAddr := nc.RemoteAddr().String()
	st := wire.NewStream(nc)

	// Рукопожатие с крышкой по времени: соединение, которое молчит после SYN, не должно занимать
	// горутину и память бесконечно — на публичный порт стучится кто угодно.
	if !setDeadline(nc, p.start.Add(helloTimeout)) {
		return
	}

	// ClientHello приходит одной записью (тип 0x16): читаем заголовок, потом тело.
	var hdr [wire.RecHdr]byte
	if err := st.ReadFull(hdr[:]); err != nil {
		return
	}
	n := int(hdr[3])<<8 | int(hdr[4])
	// Не похоже на рукопожатие TLS вовсе — отвечаем как настоящий сервер и уходим. Молчание здесь
	// отличимо не хуже, чем молчание на Hello (см. onStranger).
	if hdr[0] != 0x16 || hdr[1] != 0x03 || n < 100 || n > 4096 {
		// Присланного целиком у нас здесь нет — только заголовок записи, — и отдавать прикрытию
		// заголовок без тела было бы хуже, чем не отдавать ничего: настоящий сервер ответил бы
		// на такое ошибкой. Поэтому у этой развилки прикрытия нет, и она отвечает как alert.
		if outerUntil == 0 && p.release() {
			h.streamStranger(nc, nil)
		}
		return
	}
	rec := make([]byte, wire.RecHdr+n)
	copy(rec, hdr[:])
	if err := st.ReadFull(rec[wire.RecHdr:]); err != nil || !p.hello() || !setDeadline(nc, p.end) {
		return
	}

	hs := &noise.HS{Provider: h.opt.Conf.Provider, XLoss: true, TunDatagrams: outerUntil == 0 && noise.CanDatagram(nc)}
	defer hs.Wipe()
	if err := hs.ServerRead(h.opt.Sec.Priv, rec, nil); err != nil {
		if outerUntil == 0 && p.release() {
			h.streamStranger(nc, rec)
		}
		return
	}
	if !p.admit(hs.CheckReconnect(p.ip, time.Now())) {
		return
	}
	found := -1
	if h.opt.Policy == nil || !hs.Provider {
		found = h.findPeer(hs.PeerStatic)
	}
	trust, rights := h.opt.Conf.Trust, uint16(0xffff)
	initial := false
	if h.opt.Policy != nil && hs.Provider {
		if carrier, ok := nc.(interface{ ConnectionState() tls.ConnectionState }); ok {
			initial = carrier.ConnectionState().ServerName == ""
		}
		found, trust, rights = h.opt.Policy.Lookup(hs.PeerStatic, initial)
		if found >= len(h.opt.Conf.Peers) || rights == 0 {
			return
		}
	}
	// Пока не известен режим канала, считаем все потоки, включая
	// рукопожатия. На управляемой ноде есть место для запроса обновления,
	// даже если этот запрос пришёл раньше четвёртого пути xtun.
	managed := h.opt.Policy != nil
	if hs.Provider && found >= 0 {
		if hs.Peer.ConnID() >= wire.ConnsMax {
			return
		}
		limit := int32(wire.ConnsMax + 1) // одна замена поверх действующих путей
		if managed {
			limit++ // и служебное обновление
		}
		open := h.openStreams[found].Add(1)
		defer h.openStreams[found].Add(-1)
		if open > limit {
			return
		}
	}
	services := hs.Provider && h.opt.Conf.ServiceDir != ""
	if found < 0 && !services {
		h.logf("поток с %s: пир %s не описан в конфигурации — отказ", peerAddr,
			conf.KeyFP(hs.PeerStatic))
		if outerUntil == 0 && p.release() {
			h.streamStranger(nc, rec)
		}
		return
	}
	// Защита от воспроизведения — та же и та же общая: пир приходит с разных портов, а метка
	// времени одна на пира.
	if found >= 0 && !h.replayFresh(found, hs.Peer.Stamp) {
		h.logf("поток с %s: метка времени старее прошлой — похоже на повтор", peerAddr)
		// Повтор записанного msg1 — тоже «не наш», и отвечать на него ИНАЧЕ, чем прочим
		// неопознанным, значит рассказывать прибору, что этот Hello он подобрал правильно.
		// Прежде эта ветка закрывала соединение молча и никого не считала, то есть отвечала
		// молчанием там, где три соседние развилки отвечают оповещением. Та же правка и по той же
		// причине сделана на половине поддельного TCP (worker.go, handshake) и в реализации на C
		// (xshub.c, hs_step).
		if outerUntil == 0 && p.release() {
			h.streamStranger(nc, rec)
		}
		return
	}

	own := wire.MTUDefault
	if c := h.opt.Conf.MTU; c > 0 && c < own {
		own = c
	}
	var meter *xlink.Meter
	if hs.Provider && found >= 0 && rights&provider.Link != 0 && noise.SupportsPath(trust) {
		hs.PathFlag = noise.FlagPath | xlink.FlagSwitch
	}
	if hs.Provider && found >= 0 {
		if outerUntil == 0 && !initial {
			hs.ReconnectIP = p.ip
		}
		hs.ClassFlag = noise.FlagClasses
	}
	if hs.Provider {
		hs.ReceiveFlag = noise.FlagReceive
	}
	out, tx, rx, err := hs.ServerWrite(own)
	if err != nil {
		return
	}
	defer func() { tx.Close(); rx.Close() }()
	if err := st.WriteRaw(out); err != nil {
		return
	}
	// Подтверждение пира: одна запись известной длины.
	var chdr [wire.RecHdr]byte
	if err := st.ReadFull(chdr[:]); err != nil {
		return
	}
	cn := int(chdr[3])<<8 | int(chdr[4])
	if chdr[0] != 0x17 || cn != noise.FinBody {
		return
	}
	cbuf := make([]byte, wire.RecHdr+cn)
	copy(cbuf, chdr[:])
	if err := st.ReadFull(cbuf[wire.RecHdr:]); err != nil {
		return
	}
	if _, err := hs.ServerConfirm(rx, cbuf); err != nil {
		h.logf("поток с %s: подтверждение не сошлось", peerAddr)
		return
	}
	var sender *downlink
	var packets *noise.TunPackets
	if hs.Provider {
		ch := noise.Channel{}
		if _, ok := nc.(noise.DatagramConn); ok && found >= 0 && h.opt.Conf.LosslessPort != 0 {
			ch.Mask |= provider.Lossless
		}
		if (h.opt.Conf.ResolverPort > 0 || services) && found >= 0 {
			ch.Mask |= provider.DNS
		}
		if found >= 0 {
			ch.Mask |= provider.Tun | provider.Link
		}
		if services {
			ch.Mask |= provider.Link | provider.Down
		}
		ch.Mask &= rights
		if initial {
			ch.Mask &= provider.Link
			ch.Mode = 1
		}
		if h.trust != nil {
			current, generation := h.trust.Snapshot()
			if h.opt.Policy == nil {
				trust = current
			} else if h.opt.Conf.RevokedFile != "" {
				trust.Revoked = append(slices.Clone(trust.Revoked), current.Revoked...)
			}
			stopRevoked := context.AfterFunc(generation, func() { nc.Close() })
			defer stopRevoked()
		}
		tx, rx, err = hs.Upgrade(st, tx, rx, trust, true, &ch)
		if err != nil {
			h.logf("проверка провайдера с %s — %v", peerAddr, err)
			return
		}
		if !p.finish(found >= 0 && (ch.Peer.Role == provider.Device || ch.Peer.Role == provider.Admin)) {
			return
		}
		if found >= 0 && (!managed || initial || ch.Mode != 1 || ch.Mask != provider.Link) {
			if !h.reserveChannel(found, hs.Peer.ConnID(), ch.Mask == provider.Tun) {
				return
			}
			defer h.connections[found].Add(-1)
		}
		if outerUntil > 0 {
			privateDown := found >= 0 && ch.Mode == 0 && ch.Mask == provider.Down
			if ch.Mask != provider.Tun && ch.Mode != noise.ProbeMode && !privateDown {
				return
			}
			ch.Until = min(ch.Until, outerUntil)
		}
		if ch.Mode == noise.PathMode {
			meter = &xlink.Meter{}
		}
		if h.opt.Policy != nil {
			if initial && ch.Mode != 1 {
				return
			}
			slot, _, allow := h.opt.Policy.Lookup(hs.PeerStatic, initial)
			need := ch.Mask
			if ch.Mode == noise.PathMode {
				need |= provider.Link
			}
			if slot != found || allow&need != need {
				return
			}
		}
		if ch.Mask == provider.Tun || ch.Mask == provider.Down {
			sender = h.startDownlink(nc, hs.PeerStatic, ch.ReceiveKbps, ch.Receive)
			defer h.stopDownlink(sender)
		}
		if ch.Mask != provider.Tun {
			key := hs.PeerStatic
			hs.Wipe()
			_ = nc.SetDeadline(time.Now().Add(2 * time.Minute))
			sess := noise.NewSession(st, tx, rx, ch)
			sess.Initial = initial
			if ch.Mode == noise.ProbeMode || ch.Mode == noise.MeshMode {
				h.servePath(ctx, nc, sess, key, outerUntil != 0, trust)
				return
			}
			if ch.Mask == provider.Link && h.opt.Policy != nil {
				h.opt.Policy.Link(sess, key)
				return
			}
			if ch.Mask == provider.Lossless {
				service.Lossless(ctx, sess, nc, h.opt.Conf.LosslessPort, true)
				return
			}
			if ch.Mask == provider.DNS {
				upstream := h.opt.Resolver
				if upstream == nil {
					upstream = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: h.opt.Conf.ResolverPort}
				}
				service.ServeZoneAt(sess, upstream, func() xlink.Directory { d, _ := h.directory(h.pathTrust()); return d })
				return
			}
			if sender != nil {
				sess.SetReceive = sender.request
				if rp, ok := h.opt.Policy.(interface {
					WaitFile(context.Context, [32]byte, int) error
				}); ok && ch.Mode == 0 {
					fileCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
					defer cancel()
					sess.Pace = func(n int) error { return rp.WaitFile(fileCtx, key, n) }
				}
			}
			var remote *service.Proxy
			if found >= 0 && ch.Mode == 0 && ch.Mask == provider.Down {
				remote = &h.proxy
			}
			if err = remote.Serve(ctx, sess, h.opt.Conf.ServiceDir, key, trust.Revoked); err != nil {
				h.logf("отказ службы %d — %v", sess.Service, err)
			}
			return
		}
		if h.opt.Policy != nil {
			defer h.opt.Policy.Track(found)()
		}
		st.Until = ch.Until
		packets, err = hs.NewTunPackets(nc, tx, rx, ch, func() { h.stats.dropped.Add(1) })
		if err != nil {
			return
		}
	} else if !p.release() {
		return
	}
	classes := hs.ClassFlag&hs.Peer.Flags != 0
	connID := hs.Peer.ConnID()
	if connID >= wire.ConnsMax {
		connID = 0
	}
	peerKey := hs.PeerStatic
	stamp := hs.Peer.Stamp
	peerMTU := int(hs.Peer.MTU)
	if hs.XLoss {
		own = min(own, noise.XLossMTU)
	}
	hs.Wipe()
	_ = nc.SetDeadline(time.Time{})

	s := &session{
		st: st, nc: nc, tx: tx, rx: rx, phase: phEst, peer: found, connID: connID,
		handshakeAt: time.Now(), packets: packets, sender: sender,
	}
	s.lastAuth.Store(nowMS())
	s.batchMax.Store(wire.BatchFramesMax)
	if st.Until != 0 {
		s.classes = classes
		s.out = packets.Queue()
		packets.SetCounters(&h.qstats)
		s.batchMax.Store(1)
	}
	if peerMTU > 0 {
		// Своим пределом зажимается и здесь: число приехало из провода, а по s.mtu считается
		// подрезка MSS для трафика пир↔пир. Тот же потолок, что в worker.onCtl.
		if peerMTU > own {
			peerMTU = own
		}
		s.mtu.Store(int32(peerMTU))
	}
	tx.EnableEpochs()
	rx.EnableEpochs()
	defer func() { s.mu.Lock(); s.phase = phFree; s.mu.Unlock() }()
	h.commitStamp(found, stamp)
	// Подготовка запасного пути ещё не переводит на него обратный трафик.
	slot := &h.slots(found)[connID]
	activate := sync.OnceFunc(func() {
		if previous := slot.Swap(s); previous != nil && previous.nc != nil {
			previous.nc.Close()
		}
	})
	// Кандидат не вытесняет прежнюю сессию до первой проверенной
	// записи данных. Это позволяет клиенту отменить неудачную замену.
	if meter == nil && (st.Until == 0 || slot.Load() == nil) {
		activate()
	}
	defer slot.CompareAndSwap(s, nil)
	// Сначала дождаться последнего вызова activate из DATAGRAM.
	if packets != nil {
		defer packets.Close()
	}

	kind := "ChaCha20-Poly1305"
	if tx.Kind() == noise.AEADAES128 {
		kind = "AES-128-GCM"
	}
	// Ратчет эпох — на обоих направлениях и до первой записи данных, как и у пира.

	h.logf("пир %s поднялся потоком с %s, MTU %d, шифр %s, ключи меняются каждые %d МиБ",
		conf.KeyFP(peerKey), peerAddr, peerMTU, kind, noise.EpochBytes>>20)

	// Воркер на соединение: он нужен обработке кадров как хозяин буфера пересылки и очереди
	// устройства. Заводить его на соединение дешевле, чем протаскивать эти две вещи параметрами
	// через весь путь данных, а память — восемь килобайт на пира.
	w := &worker{h: h, row: make([]byte, wire.HdrRoom+wire.MaxRecord+wire.Tag),
		sess: map[skey]*session{}, sessMax: sessPerWorker(1)}
	if len(h.dev) > 0 {
		w.dev = h.dev[found%len(h.dev)]
	}

	// Контекст СОЕДИНЕНИЯ, производный от контекста хаба: горутина ниже будит блокирующее чтение
	// закрытием сокета (у потока нет опроса с таймаутом), и жить она обязана столько же, сколько
	// соединение. Пока она ждала отмены ХАБА, каждое поднявшееся соединение оставляло её до
	// остановки процесса — дескриптор закрывал defer, а стек горутины оставался (I-133). У пира то
	// же место сделано так же: client/stream.go, sctx/stop.
	cctx, stop := context.WithCancel(ctx)
	defer stop()
	var receive sync.Mutex
	// Проба приходит потоком, а её ответ может ждать занятого писателя.
	// На это время отпускаем приём DATAGRAM. Для эха нужен отдельный
	// буфер, потому что w.row в это время принадлежит приёмнику.
	var echo [wire.HdrRoom + 3 + wire.Tag]byte
	streamFrame := func(frame []byte) {
		if size := wire.ProbeSize(frame); packets != nil && size > 0 {
			w.countFrame(s, frame)
			receive.Unlock()
			n := wire.PackBuild(echo[wire.HdrRoom:], size)
			w.sendTo(s, echo[:], n)
			receive.Lock()
			return
		}
		w.onFrame(s, frame)
	}
	var burst qos.Burst
	if s.out != nil {
		joined := make(chan struct{})
		go func() { defer close(joined); h.transmit(cctx, s, nc) }()
		defer func() { stop(); nc.Close(); <-joined }()
	}
	if packets != nil {
		packets.StartBatched(cctx, func(pt []byte) {
			s.lastAuth.Store(nowMS())
			activate()
			receive.Lock()
			defer receive.Unlock()
			w.onFrame(s, pt)
		}, func() {
			receive.Lock()
			defer receive.Unlock()
			if w.dev != nil && w.flushDevice() != nil {
				h.stats.dropped.Add(1)
			}
		})
	}
	go func() {
		s.watchSilence(cctx)
		nc.Close()
	}()
	for {
		// Срок на КАЖДОЕ чтение, а не один на соединение: это единственная уборка, какая у сессии
		// потока есть вообще. Обслуживание (w.maintain) зовётся только из rxLoop, то есть с
		// половины поддельного TCP, и воркер этого соединения туда не попадает никогда — значит
		// уборку по простою обязано делать само чтение (I-132). Именно SetReadDeadline, а не
		// SetDeadline: в это соединение пишут ДРУГИЕ воркеры, пересылая трафик пир↔пир, и срок на
		// запись оборвал бы их.
		_ = nc.SetReadDeadline(time.Now().Add(streamIdle))
		body, rhdr, rel, err := st.ReadRecord()
		if err != nil {
			nc.Close()
			s.mu.Lock()
			s.phase = phFree
			s.mu.Unlock()
			return
		}
		pt, err := rx.Open(body, rhdr, rel)
		if err != nil {
			// В потоке испорченная запись означает конец: границы следующей известны только из
			// длины, которой мы уже не верим.
			nc.Close()
			s.mu.Lock()
			s.phase = phFree
			s.mu.Unlock()
			return
		}
		if st.Expired() {
			return
		}
		s.lastAuth.Store(nowMS())
		activate()
		if meter != nil && len(pt) > 0 && pt[0] == 2 {
			req, id, serial, e := readReport(pt, s.classes, sender != nil && sender.negotiated)
			if e != nil || h.replyPath(s, peerKey, meter, req, rel, id, serial) != nil {
				return
			}
			continue
		}
		pt, err = st.TunPayload(pt)
		if err != nil {
			return
		}
		receive.Lock()
		if len(pt) > 0 && pt[0] == wire.CtlBatch {
			if !wire.BatchIter(pt, streamFrame) {
				h.stats.dropped.Add(1)
			}
		} else {
			streamFrame(pt)
		}
		// ВСПЛЕСК КОНЧИЛСЯ ЗДЕСЬ: следующая запись придёт из ReadRecord, который блокирует, то
		// есть ждать её можно сколько угодно долго. Без этого вызова последний пакет всплеска
		// лежал бы в накопителе разгрузки до следующей записи — то есть до следующего запроса
		// того же пира, а при одном открытом соединении и тихом канале просто навсегда.
		//
		// Раньше сброса здесь не было вовсе, и работало это лишь на потоковой загрузке: накопитель
		// отдаёт содержимое сам, когда полон. То есть чем меньше трафика, тем дольше висел пакет —
		// ровно наоборот тому, что нужно человеку.
		if w.dev != nil {
			if err := w.flushDevice(); err != nil {
				h.stats.dropped.Add(1)
			}
		}
		receive.Unlock()
		burst.Yield()
	}
}

type pendingKey struct{}

func (h *Hub) listenQUIC(addr string) (*transport.Listener, error) {
	return h.carrier.ListenAdmitted(addr, h.pool().retry, func(ctx context.Context, addr net.Addr) (context.Context, error) {
		p := h.reserveHandshake(remoteIP(addr), time.Now(), true, nil)
		if p == nil {
			return nil, net.ErrClosed
		}
		// В том числе при обрыве до первого AcceptPending.
		context.AfterFunc(ctx, func() { p.quicClosed(ctx) })
		return context.WithValue(ctx, pendingKey{}, p), nil
	})
}

func (h *Hub) quicListen(ctx context.Context, port int) error {
	h.watchAdmissionDirectory(ctx)
	l, e := h.listenQUIC(fmt.Sprintf(":%d", port))
	if e != nil {
		return e
	}
	h.logf("слушаю QUIC на UDP %d", port)
	return h.quicServe(ctx, l)
}

func (h *Hub) quicServe(ctx context.Context, l *transport.Listener) error {
	defer l.Close()
	for {
		q, e := l.AcceptPending(ctx)
		if e != nil {
			return e
		}
		p := q.Context().Value(pendingKey{}).(*handshake)
		if !p.attach(q.Close) {
			q.Close()
			continue
		}
		if h.streamLive.Add(1) > h.streamLimit() {
			h.streamLive.Add(-1)
			h.pool().rejectFull()
			p.release()
			q.Close()
			continue
		}
		h.wg.Go(func() {
			defer h.streamLive.Add(-1)
			wait, cancel := context.WithDeadline(ctx, p.start.Add(helloTimeout))
			nc, err := q.Stream(wait)
			cancel()
			if err != nil {
				p.quicClosed(q.Context())
				q.Close()
				return
			}
			h.serveStream(ctx, nc, p, 0)
		})
	}
}

// Пятый канал разрешён только для замены уже занятого слота xtun.
// Рабочих слотов по-прежнему четыре. До Upgrade действует openStreams.
func (h *Hub) reserveChannel(peer, id int, tunnel bool) bool {
	if h.reserve(peer) {
		return true
	}
	if !tunnel || h.slots(peer)[id].Load() == nil {
		return false
	}
	count := &h.connections[peer]
	if count.Add(1) > wire.ConnsMax+1 {
		count.Add(-1)
		return false
	}
	return true
}

// setDeadline допускает соединения без поддержки сроков (os.File из socketpair в стендах):
// рукопожатие всё равно ограничено таймером пула приёма, который закрывает соединение.
func setDeadline(nc net.Conn, t time.Time) bool {
	err := nc.SetDeadline(t)
	return err == nil || errors.Is(err, os.ErrNoDeadline)
}
