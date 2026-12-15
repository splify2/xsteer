package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/splify2/xsteer/internal/qos"
	"github.com/splify2/xsteer/link"
	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/route"
	"github.com/splify2/xsteer/tun"
	"github.com/splify2/xsteer/wire"
	"github.com/splify2/xsteer/xlink"
)

// Режим потока: записи по НАСТОЯЩЕМУ соединению TCP вместо поддельного.
//
// Зачем он есть — в шапке wire/stream.go: на Windows поддельный TCP невозможен без драйвера, а
// заодно настоящий стек бесплатно и точно делает всё, что мы изображали руками. Цена — внешний
// транспорт становится надёжным, то есть внутренний TCP едет поверх TCP; насколько это дорого,
// решает замер (tests/loss.sh), а не спор.
//
// Чего в этом режиме НЕТ и почему:
//
//   - проб пути. Внешним MTU распоряжается ядро (оно само делает обнаружение MTU пути и режет
//     поток на сегменты), а размер записи ему безразличен. Внутренний MTU берётся из рукопожатия
//     как минимум пределов сторон — то есть первая ступень согласования остаётся, вторая теряет
//     смысл;
//   - обратной связи по сборке. Разрезанных записей здесь не бывает: поток доставляет всё и по
//     порядку, поэтому и пачка всегда полного размера;
//   - окна, PSH, голых подтверждений и прочего изображения стека. Всё это делает настоящий стек.

// streamProbeMS — как часто в режиме потока уходит проба живости. Две секунды: сторож маршрута
// считает канал живым, пока кадры от хаба не старше пяти, так что три пропущенные подряд пробы —
// уже не случайность.
const streamProbeMS = wire.StreamProbeMS

// streamStallGapMS — с какого перерыва между проверками сторожа мы считаем, что не работали МЫ, а
// не путь. То же число и тот же смысл, что у link.stallGapMS и XSC_STALL_GAP_MS в C: исправный
// сторож проверяет раз в streamWatchMS, и перерыв в секунду означает, что процессор нам не давали
// (на телефоне — дремота, в которой процесс заморожен целиком).
const streamStallGapMS = 1000

// streamWatchMS — как часто сторож потока смотрит на тишину. Тот же шаг, что у ожидания устройства
// в streamOut: точнее двухсот миллисекунд порог в восемь секунд знать незачем, а лишние
// пробуждения на телефоне стоят батареи.
const streamWatchMS = 200

// streamLive — времена последней отправки и последнего приёма ОДНОЙ сессии потока, в миллисекундах.
// Пишут их горутины отправки и приёма, читает сторож.
//
// Отдельно от c.stats.lastRx, и это не дублирование: тот общий на все соединения клиента, и живое
// соседнее соединение скрывало бы мёртвое.
type streamLive struct {
	priorityUntil atomic.Int64
	roam          chan struct{}
	out           *qos.Queue
	classes       bool
	write         sync.Mutex
	tx, rx        atomic.Int64
	packets       *noise.TunPackets
	monitor       *monitor
}

// streamJudge — решение «путь мёртв» для потока: мы отправили ПОСЛЕ последнего приёма, и тишина
// с тех пор дольше link.DeadMS.
//
// Форма та же, что у link.Conn.tick и xs_conn_tick, и расхождение в ней означало бы, что один и тот
// же пир на одном транспорте живёт, а на другом переподнимается. Из тишины вычитается не наша
// тишина двух видов: нас не исполняли (перерыв между проверками дольше streamStallGapMS) и нам
// было нечего сказать (tx <= rx). Запас обнуляется на каждом новом приёме.
type streamJudge struct {
	tickAt, stall, rxSeen int64
}

func (j *streamJudge) dead(now, tx, rx int64) bool {
	if rx != j.rxSeen {
		j.rxSeen = rx
		j.stall = 0
	}
	if j.tickAt != 0 {
		if gap := now - j.tickAt; gap > streamStallGapMS || tx <= rx {
			j.stall += gap
		}
	}
	j.tickAt = now
	return tx > rx && now-rx-j.stall > link.DeadMS
}

// streamSession поднимает соединение в режиме потока и работает до его обрыва.
func (c *Client) streamSession(ctx context.Context, id int, dev tun.Device) error {
	return c.streamAttempt(ctx, id, dev, c.netChanged())
}

func (c *Client) streamEgress(ctx context.Context) ([4]byte, error) {
	if c.dialControl == nil {
		return linkEgress(c.hub.addr)
	}
	// Проверяем тот же физический интерфейс, а не адрес собственного TUN.
	d := net.Dialer{Control: c.dialControl, Timeout: time.Second}
	addr := net.JoinHostPort(c.opt.Conf.Peers[0].Endpoint, fmt.Sprint(c.streamPort()))
	nc, err := d.DialContext(ctx, "udp4", addr)
	if err != nil {
		return [4]byte{}, err
	}
	defer nc.Close()
	return [4]byte(nc.LocalAddr().(*net.UDPAddr).IP.To4()), nil
}

// Переезд на том же UDP-сокете проверяет сам QUIC (PATH_CHALLENGE).
// Смена интерфейса с закреплённым сокетом может потребовать нового набора.
// TCP, явный сигнал платформы и незавершённое рукопожатие прерываем сразу.
func (c *Client) watchStreamNet(ctx context.Context, cancel context.CancelFunc, id int, changed *netEvent) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-changed.done:
		}
		live := c.lanes[id].Load()
		if !changed.roam || live == nil || live.packets == nil {
			cancel()
			return
		}
		changed = c.netChanged()
		at := nowMS()
		select {
		case live.roam <- struct{}{}:
		default: // проба уже ожидает отправки
		}
		select {
		case <-ctx.Done():
			return
		case <-changed.done:
			continue
		case <-time.After(time.Second):
			if live.rx.Load() <= at && c.lanes[id].Load() == live {
				cancel()
				return
			}
		}
	}
}

func (c *Client) streamAttempt(parent context.Context, id int, dev tun.Device, changed *netEvent) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	go c.watchStreamNet(ctx, cancel, id, changed)
	err := c.streamPath(ctx, id, dev)
	if ctx.Err() != nil && parent.Err() == nil {
		return errors.New("сеть изменилась — поднимаю соединение заново")
	}
	return err
}

// После потери установленного пути ограничиваем паузы и время набора.
// При длительной недоступности возвращаем обычный экспоненциальный интервал.
func (c *Client) recovering() bool {
	last := c.stats.lastRx.Load()
	return last != 0 && nowMS()-last < 60000
}

func (c *Client) streamPath(ctx context.Context, id int, dev tun.Device) error {
	addr := net.JoinHostPort(c.opt.Conf.Peers[0].Endpoint, fmt.Sprint(c.streamPort()))
	// Control привязывает СВОЙ сокет к физическому интерфейсу, чтобы соединение к хабу не ушло в
	// туннель (см. tun/pin_windows.go). Там же объяснено, почему это лучше маршрута-обхода: чужой
	// трафик к адресу хаба — ssh на тот же сервер, например — остаётся в туннеле.
	d := net.Dialer{Timeout: 10 * time.Second, Control: c.dialControl}
	quicWait := 1500 * time.Millisecond
	if c.recovering() {
		d.Timeout = 1200 * time.Millisecond
		quicWait = 900 * time.Millisecond
	}
	var nc net.Conn
	var err error
	live := c.currentCatalog()
	modes := live.modes(c.hub.pub)
	if modes == 0 {
		return errors.New("транспорт профиля недоступен на выбранной ноде")
	}
	if modes&2 != 0 && (modes == 2 || time.Now().After(c.retryUDP[id])) {
		probe, cancel := context.WithTimeout(ctx, quicWait)
		nc, err = live.carrier.DialQUIC(probe, addr, c.dialControl, live.cfg.BrutalBPS)
		cancel()
		if modes&1 != 0 && err != nil && ctx.Err() == nil {
			c.retryUDP[id] = time.Now().Add(15 * time.Second)
			c.logf("QUIC недоступен, пробую TCP — %v", err)
		}
	}
	quicPath := nc != nil
	if !quicPath && modes&1 != 0 {
		nc, err = live.carrier.DialTCP(ctx, &d, addr)
		if err != nil {
			c.retryUDP[id] = time.Time{}
		}
	}
	if err != nil {
		return err
	}
	if quicPath && modes&1 != 0 {
		c.retryUDP[id] = time.Now().Add(30 * time.Second)
	}
	if tc, ok := nc.(*net.TCPConn); ok {
		// Без задержки Нейгла: мелкий кадр (внутреннее подтверждение, проба, keepalive) не должен
		// ждать, пока наберётся сегмент. Задержка здесь стоила бы кругов внутреннему TCP.
		_ = tc.SetNoDelay(true)
		// Размеры буферов НЕ задаём: явный setsockopt отключает автоподстройку и режется по
		// net.core.{r,w}mem_max. Объяснение с числами — в шапке wire/stream.go.
	}
	c.logf("соединение %d: поток к %s открыт", id, addr)

	home := c.homePath(nc)
	p, err := c.prepare(ctx, id, nc, home)
	if err != nil && quicPath && modes&1 != 0 && ctx.Err() == nil {
		nc.Close()
		// Сбой до публикации сессии. Новый IK, те же корни и политика TLS.
		nc, err = live.carrier.DialTCP(ctx, &d, addr)
		if err != nil {
			c.retryUDP[id] = time.Time{}
			return err
		}
		quicPath = false
		home = c.homePath(nc)
		p, err = c.prepare(ctx, id, nc, home)
	}
	if err != nil {
		nc.Close()
		return err
	}
	if quicPath {
		c.retryUDP[id] = time.Time{}
	}
	defer c.pathStatus[id].Store(nil)
	if c.probe == nil {
		if err := c.activate(p); err != nil {
			p.close()
			return err
		}
	}
	if id == 0 && c.opt.StreamState != nil && c.probe == nil {
		defer c.opt.StreamState(0)
	}
	for {
		next, err := c.runPrepared(ctx, id, dev, p, home)
		p.close()
		if next == nil {
			return err
		}
		p = next
	}
}

func (c *Client) prepare(ctx context.Context, id int, nc net.Conn, path xlink.Path) (*prepared, error) {
	stop := context.AfterFunc(ctx, func() { nc.Close() })
	defer stop()
	st := wire.NewStream(nc)
	hs := &noise.HS{Provider: c.opt.Conf.Provider, TunDatagrams: path.Key == c.hub.pub && noise.CanDatagram(nc)}
	defer hs.Wipe()
	if hs.Provider {
		hs.ClassFlag = noise.FlagClasses
	}

	mtuSay := wire.MTUDefault
	if c.opt.Conf.MTU > 0 && c.opt.Conf.MTU < mtuSay {
		mtuSay = c.opt.Conf.MTU
	}
	// Само рукопожатие — общее с поддельным TCP (см. doClientHandshake). Здесь только рамка потока:
	// Hello уходит одним вызовом (резать его на сегменты — дело ядра), ответ собирается запись за
	// записью. Крышка по времени на всё рукопожатие: чтения потока блокирующие и про контекст не
	// знают.
	_ = nc.SetDeadline(time.Now().Add(15 * time.Second))
	hres, err := c.doClientHandshake(hs, &streamHello{st: st}, mtuSay, id, true)
	if err != nil {
		return nil, err
	}
	tx, rx := hres.tx, hres.rx
	p := &prepared{nc: nc, st: st, path: path}
	if hs.Provider {
		ch := noise.Channel{Mask: 1, Receive: true, ReceiveKbps: c.opt.Conf.ReceiveRate()}
		trust, generation := c.trust.Snapshot()

		if hres.peer.Flags&noise.FlagPath != 0 && noise.SupportsPath(trust) {
			ch.Mode = noise.PathMode
			p.enabled = true
		}
		tx, rx, err = hs.UpgradeClient(st, tx, rx, trust, &ch)
		if err != nil {
			return nil, err
		}
		// Первое обновление часто содержит отзывы посторонних ключей.
		// Перепроверяем именно удостоверения этого соединения.
		watch, stopWatch := context.WithCancel(context.Background())
		joined := make(chan struct{})
		p.stopRevoked = func() { stopWatch(); <-joined }
		peerChain := hs.PeerChain
		go func() {
			defer close(joined)
			c.watchTrust(watch, generation, trust, peerChain, ch, nc)
		}()
		p.channel = ch
		p.classes = hs.Peer.Flags&hs.ClassFlag != 0
		st.Until = ch.Until
		p.packets, err = hs.NewTunPacketsWithStats(nc, tx, rx, ch, func(reason noise.DropReason) {
			switch reason {
			case noise.DropSend:
				c.stats.datagramTX.Add(1)
			case noise.DropReceive:
				c.stats.datagramRX.Add(1)
			case noise.DropFEC:
				c.stats.fecDrop.Add(1)
			}
			c.stats.dropped.Add(1)
		})
		if err != nil {
			p.stopRevoked()
			tx.Close()
			rx.Close()
			return nil, err
		}
		if p.packets != nil {
			c.logf("соединение %d: xtun QUIC DATAGRAM до %d байт", id, noise.DatagramMax)
		}
	}
	_ = nc.SetDeadline(time.Time{})
	// Согласование MTU: первая ступень та же — минимум пределов сторон. Второй (проб пути) в
	// потоке нет: сегментацией распоряжается ядро.
	mtu := mtuSay
	if p := int(hres.peer.MTU); p > 0 && p < mtu {
		mtu = p
	}
	// Ратчет эпох включается ДО первой записи данных и на обоих направлениях: номер эпохи
	// считается из смещения, и сторона, включившая его позже, разошлась бы с другой (см.
	// noise/epoch.go). На проводе от этого не меняется ни один байт.
	tx.EnableEpochs()
	rx.EnableEpochs()

	p.tx, p.rx, p.mtu = tx, rx, mtu
	return p, nil
}

// Первая запись данных публикует новый слот на хабе. Ограничиваем
// запись, чтобы затормозивший кандидат не задерживал остановку.
func (c *Client) activate(p *prepared) error {
	row := make([]byte, wire.HdrRoom+8+wire.Tag)
	n := wire.MTUBuild(row[wire.HdrRoom:wire.HdrRoom+8], p.mtu)
	if n == 0 {
		return noise.ErrChannel
	}
	_ = p.nc.SetWriteDeadline(time.Now().Add(time.Second))
	defer p.nc.SetWriteDeadline(time.Time{})
	return c.streamSend(p.st, p.tx, row, n)
}

func (c *Client) runPrepared(ctx context.Context, id int, dev tun.Device, p *prepared, home xlink.Path) (*prepared, error) {
	nc, st, tx, rx, mtu := p.nc, p.st, p.tx, p.rx, p.mtu
	stopConn := context.AfterFunc(ctx, func() { nc.Close() })
	defer stopConn()
	live := &streamLive{roam: make(chan struct{}, 1), packets: p.packets, monitor: c.startMonitor(p, home, id)}
	live.rx.Store(nowMS())
	c.logf("соединение %d: рукопожатие прошло, шифр %s, MTU %d (поток), ключи меняются каждые %d МиБ",
		id, tx.Kind(), mtu, noise.EpochBytes>>20)
	info := StreamInfo{Transport: "tcp", Cipher: tx.Kind().String(), MTU: mtu, Channel: p.channel}
	if _, ok := nc.(noise.DatagramConn); ok {
		info.Transport = "quic"
	}
	if c.opt.Negotiated != nil {
		c.opt.Negotiated(info)
	}
	if c.probe != nil {
		c.probe.StreamInfo = info
		if deadline, ok := ctx.Deadline(); ok {
			_ = nc.SetDeadline(deadline)
		}
		return nil, c.probe.measure(st, tx, rx)
	}
	live.tx.Store(nowMS())
	if id == 0 {
		c.applyMTU(dev, dev.Name(), mtu, "согласовано в рукопожатии (поток)")
	}
	if id == 0 && c.opt.StreamState != nil {
		c.opt.StreamState(mtu)
	}
	c.mtuPub.Store(int64(mtu))
	c.stats.up.Add(1)
	c.stats.lastHandshake.Store(time.Now().Unix())
	defer c.stats.up.Add(-1)

	sctx, stop := context.WithCancel(ctx)
	defer stop()
	workers := 3
	done := make(chan error, 4)
	if c.opt.Conf.Provider {
		live.out = qos.NewQueue()
		live.classes = p.classes
		p.packets.SetCounters(&c.qstats)
		c.lanes[id].Store(live)
		workers++
		go func() { done <- c.sendQueued(sctx, p, live) }()
	}
	go func() { done <- c.streamIn(sctx, id, st, rx, dev, live) }()
	go func() { done <- c.streamOut(sctx, id, st, tx, dev, mtu, live) }()
	go func() { done <- c.streamWatch(sctx, live) }()
	ready := make(chan *prepared)
	var changing sync.WaitGroup
	if c.opt.Conf.Provider {
		changing.Go(func() { c.renew(sctx, id, p, ready) })
	}
	if live.monitor != nil && c.opt.Conf.Transport == "auto" {
		changing.Go(func() { c.change(sctx, live.monitor, ready) })
	}
	var next *prepared
	var err error
	count := workers
waiting:
	for {
		select {
		case err = <-done:
			count--
			break waiting
		case candidate := <-ready:
			if e := c.activate(candidate); e != nil {
				candidate.close()
				continue
			}
			next = candidate
			break waiting
		}
	}
	stop()
	c.lanes[id].CompareAndSwap(live, nil)
	nc.Close() // разбудить чтение и запись до ожидания остальных горутин
	for i := 0; i < count; i++ {
		<-done
	}
	changing.Wait()
	return next, err
}

// streamWatch — сторож сессии потока: возвращает причину, по которой её надо оборвать, или
// ошибку контекста, когда сессия кончилась сама.
//
// СМЕНА ПОКОЛЕНИЯ СЕТИ. У поддельного TCP её читает timeLoop, а у потока долго не читал никто —
// и на телефоне это был единственный режим. Сессия потока висит в блокирующем ReadRecord без
// срока: после пробуждения (NAT и хаб уже забыли соединение) или смены Wi-Fi на LTE сокет,
// открытый в прежней сети, «жив» для ядра, пробы ложатся в его буфер, а туннель не несёт ничего,
// пока ядро не сдастся по повторам — при tcp_retries2 = 15 это около пятнадцати минут. Сигнал о
// смене был (NetChanged с платформы, netlink на Linux), но до потока он не доходил.
//
// streamAttempt отменяет контекст даже во время подключения и рукопожатия.
// Закрытие сокета разблокирует ReadRecord и застрявшую запись.
//
// МЁРТВЫЙ ХАБ (I-134). Сам поток TCP о смерти хаба узнаёт через минуты: пока ядро не исчерпало
// повторы, соединение для него живо. У реализации на C правило «шлём, а в ответ тишина дольше
// порога» стояло в цикле потока с самого начала, у пира на Go — только в поддельном TCP
// (link.Conn.Tick). Решение — streamJudge, порог тот же link.DeadMS. Проверка живёт ЗДЕСЬ, а не в
// streamOut, потому что к мёртвому хабу запись застревает: буфер сокета полон, WriteRecord
// блокирует, и цикл отправки не дошёл бы до проверки никогда.
func (c *Client) streamWatch(ctx context.Context, live *streamLive) error {
	t := time.NewTicker(streamWatchMS * time.Millisecond)
	defer t.Stop()
	var j streamJudge
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
		if j.dead(nowMS(), live.tx.Load(), live.rx.Load()) {
			return fmt.Errorf("поток молчит %d мс при активной отправке — поднимаю заново",
				link.DeadMS)
		}
	}
}

// streamOut: TUN → поток. Пачка собирается так же, как в поддельном TCP, но резать запись на
// сегменты не нужно — это работа ядра.
func (c *Client) streamOut(ctx context.Context, id int, st *wire.Stream, tx *noise.Keys,
	dev tun.Device, mtu int, live *streamLive) error {
	row := make([]byte, wire.HdrRoom+wire.MaxRecord+wire.Tag)
	slab := make([]byte, wire.BatchFramesMax*wire.MTUDefault)
	frames := make([][]byte, 0, wire.BatchFramesMax)
	keep := int64(c.opt.Conf.Peers[0].Keepalive) * 1000
	last := nowMS()
	lastProbe := int64(0)
	lastReport := nowMS()
	var more, roam bool
	send := func(n int) error { live.write.Lock(); defer live.write.Unlock(); return c.streamSend(st, tx, row, n) }
	for ctx.Err() == nil {
		// Проверяем обратное направление по времени даже при непрерывной
		// отправке. На пути xlink для этого служит также ответ 8.
		now := nowMS()
		if live.monitor != nil && now-lastReport >= streamProbeMS {
			answered := live.monitor.lastID.Load() == live.monitor.seq.Load()
			live.write.Lock()
			err := live.monitor.send()
			live.write.Unlock()
			if err != nil {
				return err
			}
			lastReport = now
			live.tx.Store(now)
			// Ответ на отчёт уже подтверждает обратное направление.
			// Если предыдущий отчёт потерялся, сохраняем отдельную пробу.
			if answered {
				lastProbe = now
			}
		}
		select {
		case <-live.roam:
			roam = true
		default:
		}
		if roam || now-lastProbe >= streamProbeMS {
			roam = false
			if n, ok := wire.ProbeBuild(row[wire.HdrRoom:wire.HdrRoom+wire.ProbeMin], wire.ProbeMin); ok {
				if err := send(n); err != nil {
					return err
				}
				last = now
				live.tx.Store(now)
			}
			lastProbe = now
		}
		var ok bool
		var err error
		if c.opt.Conf.Provider && id != 0 {
			// У дополнительных путей пакеты отправляет sendQueued.
			// Просыпаемся только для следующего служебного кадра.
			due := lastProbe + streamProbeMS
			if live.monitor != nil {
				due = min(due, lastReport+streamProbeMS)
			}
			if keep > 0 {
				due = min(due, max(last, live.tx.Load())+keep)
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-live.roam:
				// Интервал штатной пробы больше срока проверки нового адреса.
				roam = true
				continue
			case <-time.After(time.Duration(due-nowMS()) * time.Millisecond):
			}
		} else if more {
			// Wintun сигнализирует о поступлении данных однократно.
			// Перед новым ожиданием опустошаем кольцо до ErrAgain.
			ok = true
		} else {
			ok, err = dev.WaitRead(200 * time.Millisecond)
		}
		if err != nil {
			return err
		}
		if !ok {
			// Keepalive: пустая запись с разбросом интервала. Настоящий TCP держит соединение
			// своими средствами лишь через часы, а отображение NAT живёт минуты.
			if keep > 0 && nowMS()-max(last, live.tx.Load()) >= keep {
				if err := send(0); err != nil {
					return err
				}
				last = nowMS()
				live.tx.Store(last)
			}
			continue
		}
		frames = frames[:0]
		used, total := 0, wire.BatchHdr
		// --no-batch обязан действовать И в потоке. Раньше ключ здесь просто не читался: разбор
		// его принимал, справка обещала «везу по одному кадру», а поток всё равно собирал пачки.
		// Ключ, который молча ничего не делает, хуже отсутствующего — человек считает, что
		// настроил совместимость с хабом, который пачек не понимает, и ищет причину где угодно,
		// только не в нём.
		maxFrames := wire.BatchFramesMax
		// Хаб без 0x80 получает прежние пачки, пока путь один. После
		// расширения выбираем очередь отдельно для каждого IP-пакета.
		queued := live.out != nil && (live.classes || live.packets != nil || c.parallel.Load())
		if !queued && (c.opt.NoBatch || live.packets != nil) {
			maxFrames = 1
		}
		for reads := 0; len(frames) < maxFrames && reads < wire.BatchFramesMax; reads++ {
			if len(frames) > 0 && total+2+mtu > wire.MaxPlain-wire.ChannelHeader {
				break
			}
			// WaitRead мог проснуться уже после смены ключей. Пакет
			// должен забрать новый владелец, когда его путь опубликован.
			if ctx.Err() != nil {
				return ctx.Err()
			}
			n, err := dev.Read(slab[used : used+wire.MTUDefault])
			if errors.Is(err, tun.ErrAgain) {
				more = false
				break
			}
			if err != nil {
				return err
			}
			more = n > 0
			if !more {
				break
			}
			f := slab[used : used+n]
			// Тот же отброс, что в outbound: IPv6 и мусор к хабу не едут и за активную отправку
			// не сходят (см. tunnelable).
			if !c.tunnelable(f) {
				continue
			}
			route.MSSClamp(f, mtu)
			if queued {
				// enqueue копирует или шифрует пакет сразу. Можно повторно
				// читать в то же место без нового WaitRead на каждый пакет.
				c.enqueue(ctx, f)
				continue
			}
			frames = append(frames, f)
			used += n
			total += 2 + n
		}
		if len(frames) == 0 {
			continue
		}
		var pn int
		if len(frames) == 1 {
			pn = copy(row[wire.HdrRoom:], frames[0])
		} else {
			pn = wire.BatchBuild(row[wire.HdrRoom:], frames)
			if pn == 0 {
				continue
			}
		}
		if !live.packets.Send(row[wire.HdrRoom : wire.HdrRoom+pn]) {
			if err := send(pn); err != nil {
				return err
			}
		}
		last = nowMS()
		live.tx.Store(last)
		c.stats.txPkts.Add(uint64(len(frames)))
		for _, f := range frames {
			c.stats.txBytes.Add(uint64(len(f)))
		}
		// Ретайра по объёму здесь БОЛЬШЕ НЕТ, и это осознанно. Он существовал ровно для того,
		// чтобы 32-битное смещение не завернулось и не повторило nonce; теперь смещение
		// 64-битное (см. шапку wire.Stream), заворот недостижим, а ронять живое соединение
		// каждый гигабайт — ощутимая беда: внутренние TCP-сессии рвутся на ровном месте.
		//
		// Периодическая смена ключей ради прямой секретности — отдельная задача, и делать её
		// надо тоже без разрыва: эпохами, как в veil (epoch.Advance ратчетит корень, номер
		// эпохи входит в контекст KDF, рукопожатие не повторяется).
	}
	return ctx.Err()
}

// streamSend шифрует и отправляет одну запись.
func (c *Client) streamSend(st *wire.Stream, tx *noise.Keys, row []byte, n int) error {
	return tx.WriteTun(st, row, n)
}

// streamIn: поток → TUN.
func (c *Client) streamIn(ctx context.Context, id int, st *wire.Stream, rx *noise.Keys,
	dev tun.Device, live *streamLive) error {
	s := &sess{} // нужен onFrame: в потоке из него используется только запись в устройство
	mu := &sync.Mutex{}
	if c.opt.Conf.Provider {
		mu = &c.receiveMu
	}
	if id == 0 && c.opt.Conf.Provider {
		tickCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		defer func() { cancel(); <-done }()
		go func() {
			defer close(done)
			timer := time.NewTimer(time.Hour)
			defer timer.Stop()
			for {
				deadline, wake := c.order.Deadline()
				var tick <-chan time.Time
				if deadline.IsZero() {
					timer.Stop()
				} else {
					timer.Reset(time.Until(deadline))
					tick = timer.C
				}
				select {
				case <-tickCtx.Done():
					return
				case <-wake:
					continue
				case <-tick:
					mu.Lock()
					flush := false
					c.order.Tick(time.Now(), func(b []byte) { c.receive(s, id, b, dev, live); flush = true })
					if flush {
						c.flush(dev)
					}
					mu.Unlock()
				}
			}
		}()
	}
	if live.packets != nil {
		live.packets.Start(ctx, func(pt []byte) {
			mu.Lock()
			defer mu.Unlock()
			live.rx.Store(nowMS())
			c.receive(s, id, pt, dev, live)
			c.flush(dev)
		})
	}
	for ctx.Err() == nil {
		body, hdr, rel, err := st.ReadRecord()
		if err != nil {
			return err
		}
		pt, err := rx.Open(body, hdr, rel)
		if err != nil {
			// В потоке испорченная запись означает, что дальше читать нечего: границы следующей
			// известны только из длины, которой мы уже не верим.
			return fmt.Errorf("запись не расшифровалась: %w", err)
		}
		// Любая расшифрованная запись — ответ хаба, включая keepalive и эхо на пробу.
		if live.monitor != nil && len(pt) > 0 && pt[0] == 2 {
			if err := c.observe(live.monitor, pt, rel); err != nil {
				return err
			}
			now := nowMS()
			live.rx.Store(now)
			c.stats.lastRx.Store(now)
			continue
		}
		pt, err = st.TunPayload(pt)
		if err != nil {
			return err
		}
		live.rx.Store(nowMS())
		mu.Lock()
		if len(pt) > 0 && pt[0] == wire.CtlBatch {
			if !wire.BatchIter(pt, func(f []byte) { c.receive(s, id, f, dev, live) }) {
				c.stats.batchDrop.Add(1)
				c.stats.dropped.Add(1)
			}
		} else {
			c.receive(s, id, pt, dev, live)
		}
		// ВСПЛЕСК КОНЧИЛСЯ ЗДЕСЬ, и устройству надо об этом сказать.
		//
		// Одна запись — один всплеск: следующая придёт из ReadRecord, который блокирует, то есть
		// ждать её, держа пакеты в буфере устройства, можно сколько угодно долго. Накапливающее
		// устройство без этого вызова положило бы последний пакет всплеска в буфер и оставило бы
		// его там до следующей записи — то есть навсегда, если человек открыл одну страницу и
		// замолчал. Быстрый путь (поддельный TCP) звал Flush с самого начала, а этот — нет, и
		// работало это лишь потому, что режим потока пока применялся там, где накопления нет.
		//
		// Там, где Flush ничего не делает, вызов ничего и не стоит.
		c.flush(dev)
		mu.Unlock()
	}
	return ctx.Err()
}

func (c *Client) streamPort() int {
	if c.opt.StreamPort > 0 {
		return c.opt.StreamPort
	}
	if port := c.updatedPort.Load(); port != 0 {
		return int(port)
	}
	return c.hub.port
}

var _ = link.PSH
