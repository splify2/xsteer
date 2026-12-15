package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/internal/qos"
	"github.com/splify2/xsteer/xlink"
)

func numCPU() int { return runtime.NumCPU() }

func parseIP4(s string) ([4]byte, error) {
	var out [4]byte
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() == nil {
		return out, fmt.Errorf("адрес хаба не разобран: %s", s)
	}
	copy(out[:], ip.To4())
	return out, nil
}

func ip4str(v uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

type DropStats struct {
	TUN        uint64 `json:"tun"`
	Queue      uint64 `json:"queue"`
	Reorder    uint64 `json:"reorder"`
	Batch      uint64 `json:"batch"`
	DatagramTX uint64 `json:"datagram_tx"`
	DatagramRX uint64 `json:"datagram_rx"`
	FEC        uint64 `json:"fec"`
}

// State — снимок состояния для того, кто спросит: службы надзора, графического клиента, отладки.
//
// Секретов здесь нет ни одного, и это не обещание, а следствие: собирается снимок из счётчиков и
// из conf.Conf, до приватного ключа отсюда не дотянуться.
type State struct {
	Queue        qos.Delays     `json:"queue_us"`
	Route        xlink.Route    `json:"route,omitzero"`
	Switches     []xlink.Switch `json:"switches,omitempty"`
	Drops        DropStats      `json:"drops"`
	Classes      qos.Stats      `json:"classes"`
	Paths        []PathStatus   `json:"xlink,omitempty"`
	Schema       int            `json:"schema"`
	Device       string         `json:"device"`
	Up           bool           `json:"up"`
	Conns        int            `json:"conns"`
	MTU          int            `json:"mtu"`
	MTUConfirmed int            `json:"mtu_confirmed"`
	Hub          string         `json:"hub"`
	HubKey       string         `json:"hub_key"`
	HandshakeAge int64          `json:"handshake_age"`
	TXPackets    uint64         `json:"tx_packets"`
	TXBytes      uint64         `json:"tx_bytes"`
	RXPackets    uint64         `json:"rx_packets"`
	RXBytes      uint64         `json:"rx_bytes"`
	Dropped      uint64         `json:"dropped"`
}

// Snapshot собирает состояние. Счётчики читаются без общего замка: они только растут, и
// расхождение на несколько пакетов в снимке безвредно, а замок на пути, который ведёт счёт на
// каждый пакет, — нет.
func (c *Client) Snapshot(devName string) State {
	age := int64(-1)
	if hs := c.stats.lastHandshake.Load(); hs != 0 {
		age = time.Now().Unix() - hs
	}
	// Одно чтение на оба поля: между двумя Load последняя сессия может уйти, и наружу уехала бы
	// пара «поднят, соединений ноль», по смыслу невозможная.
	up := c.stats.up.Load()
	var paths []PathStatus
	for i := range c.pathStatus {
		if p := c.pathStatus[i].Load(); p != nil {
			v := *p
			v.Local = v.Local.Snapshot()
			paths = append(paths, v)
		}
	}
	current, events := c.routing.snapshot()
	route := current.route()
	hub := c.hub.str
	key := c.hub.pub
	if route.Exit.IsValid() {
		hub = route.Exit.String()
		key = current.home.Key
	}
	return State{
		Queue: c.qstats.Delays(time.Now()),
		Route: route, Switches: events,
		Paths: paths, Schema: 1, Classes: c.flows.Snapshot(time.Now(), &c.qstats),
		Device:       devName,
		Up:           up > 0,
		Conns:        int(up),
		MTU:          int(c.mtuNow.Load()),
		MTUConfirmed: int(c.mtuPub.Load()),
		Hub:          hub,
		HubKey:       conf.KeyFP(key),
		HandshakeAge: age,
		TXPackets:    c.stats.txPkts.Load(),
		TXBytes:      c.stats.txBytes.Load(),
		RXPackets:    c.stats.rxPkts.Load(),
		RXBytes:      c.stats.rxBytes.Load(),
		Dropped:      c.stats.dropped.Load(),
		Drops: DropStats{
			TUN: c.stats.tunDrop.Load(), Queue: c.stats.queueDrop.Load(), Reorder: c.stats.orderDrop.Load(), Batch: c.stats.batchDrop.Load(),
			DatagramTX: c.stats.datagramTX.Load(), DatagramRX: c.stats.datagramRX.Load(), FEC: c.stats.fecDrop.Load(),
		},
	}
}

// stateLoop пишет состояние в файл раз в две секунды.
//
// Через временный файл и переименование: читатель не должен увидеть половину файла. Это тот же
// приём и та же причина, что в движке на C, — состояние читают сторонние программы, и «иногда
// битый JSON» они переживают хуже, чем «немного устаревший».
func (c *Client) stateLoop(ctx context.Context, devName string) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	write := func(st State) {
		b, err := json.Marshal(st)
		if err != nil {
			return
		}
		tmp := c.opt.StatePath + ".tmp"
		if err := os.MkdirAll(filepath.Dir(c.opt.StatePath), 0o755); err != nil {
			return
		}
		if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
			return
		}
		_ = os.Rename(tmp, c.opt.StatePath)
	}
	for {
		write(c.Snapshot(devName))
		select {
		case <-ctx.Done():
			// Последний снимок при уходе: иначе файл остался бы врать «up», пока его кто-нибудь не
			// перечитает. Ноль пишется В СНИМОК, а не в счётчик: up — число живых соединений,
			// которым владеют сессии и уменьшают его своими defer; обнуление под ними уводило бы
			// его в минус для любого другого читателя.
			st := c.Snapshot(devName)
			st.Up, st.Conns = false, 0
			write(st)
			return
		case <-t.C:
		}
	}
}
