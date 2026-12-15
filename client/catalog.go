package client

import (
	"bytes"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/transport"
	"github.com/splify2/xsteer/xlink"
)

// Все потоки туннеля и пробы получают один неизменяемый снимок.
type catalog struct {
	cfg     *conf.Conf
	carrier transport.Client
	list    xlink.Directory
}

func (c *Client) currentCatalog() *catalog {
	if v := c.catalog.Load(); v != nil {
		return v
	}
	return &catalog{cfg: c.opt.Conf, carrier: c.carrier}
}

func (c *Client) acceptDirectory(raw []byte) *catalog {
	c.catalogMu.Lock()
	defer c.catalogMu.Unlock()
	old := c.currentCatalog()
	if len(raw) == 0 || bytes.Equal(old.cfg.SignedNodes, raw) {
		return old
	}
	// Блокировка могла ожидать публикации новых отзывов или корня XSU2.
	trust, _ := c.trust.Snapshot()
	base := old.cfg.RoutingBase(raw, trust)
	cfg, d, err := base.WithDirectory(raw, trust)
	if err != nil {
		return old
	}
	carrier, err := transport.NewClientWithCA(cfg.TLSName, "", cfg.TLSCA)
	if err != nil {
		return old
	}
	if _, present := d.Find(c.hub.pub); !present && (c.opt.Pinned || c.opt.FixedEndpoint || c.opt.KillSwitch) {
		c.logf("Выбранный узел отключён в каталоге. Закрепление сохранено, автоматической замены нет")
	} else if save := c.opt.SaveDirectory; save != nil {
		err = save(cfg.SignedNodes)
	} else if c.opt.Credentials != nil {
		err = c.opt.Credentials(conf.Credentials{Chain: cfg.Trust.Chain, Nodes: cfg.SignedNodes})
	}
	if err != nil {
		c.logf("Каталог xlink обновлён до перезапуска. Не удалось записать профиль, проверьте права на файл и каталог")
	}
	next := &catalog{cfg, carrier, d}
	c.catalog.Store(next)
	trust.Names = d.Names()
	c.trust.Publish(trust)
	return next
}

func (c *Client) initCatalog() {
	cfg := c.opt.Conf
	d, err := xlink.Verify(cfg.SignedNodes, cfg.Trust, uint64(time.Now().Unix()))
	if err == nil {
		c.catalog.Store(&catalog{cfg, c.carrier, d})
	}
}

// Прямое соединение и запрос XSU2 используют одну подписанную маску.
// Для профиля без каталога действуют только локальные настройки.
func (v *catalog) modes(key [32]byte) byte {
	modes := byte(3)
	if n, ok := v.list.Find(key); ok {
		modes = n.Modes
	} else if len(v.cfg.SignedNodes) != 0 && (len(v.cfg.Peers) != 1 || v.cfg.Peers[0].Name != "") {
		return 0
	}
	switch v.cfg.Transport {
	case "tcp":
		modes &= 1
	case "quic":
		modes &= 2
	}
	if !v.cfg.Provider {
		modes &= 1
	}
	return modes
}

// XSN2 и XSQ2 не заменяют профиль. Сохраняем список входов в памяти,
// чтобы при переподключении повторить последний разрешённый маршрут.
func (c *Client) rememberEntries(list xlink.Directory) {
	c.catalogMu.Lock()
	defer c.catalogMu.Unlock()
	live := c.currentCatalog()
	if len(live.list.SNI) == 0 && list.Start >= live.list.Start {
		c.catalog.Store(&catalog{live.cfg, live.carrier, list})
	}
}
