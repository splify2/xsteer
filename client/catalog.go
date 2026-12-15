package client

import (
	"bytes"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/provider"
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

func (c *Client) acceptDirectory(raw []byte, trust provider.Trust) *catalog {
	c.catalogMu.Lock()
	defer c.catalogMu.Unlock()
	old := c.currentCatalog()
	if len(raw) == 0 || bytes.Equal(old.cfg.SignedNodes, raw) {
		return old
	}
	cfg, d, err := old.cfg.WithDirectory(raw, trust)
	if err != nil {
		return old
	}
	carrier, err := transport.NewClientWithCA(cfg.TLSName, "", cfg.TLSCA)
	if err != nil {
		return old
	}
	if save := c.opt.SaveDirectory; save != nil {
		err = save(cfg.SignedNodes)
	} else if c.opt.Credentials != nil {
		err = c.opt.Credentials(conf.Credentials{Chain: cfg.Trust.Chain, Nodes: cfg.SignedNodes})
	}
	if err != nil {
		c.logf("Каталог xlink обновлён до перезапуска. Не удалось записать профиль, проверьте права на файл и каталог")
	}
	next := &catalog{cfg, carrier, d}
	c.catalog.Store(next)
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
