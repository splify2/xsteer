package client

import (
	"bytes"
	"context"
	"net"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/transport"
	"github.com/splify2/xsteer/xlink"
)

func (c *Client) updates(ctx context.Context) {
	cfg := c.opt.Conf
	saved := cfg
	var revision uint64
	timer := time.NewTicker(time.Minute)
	defer timer.Stop()
	for {
		data, e := c.fetchUpdate(ctx)
		if e == nil {
			c.catalogMu.Lock()
			next, rev, e := c.acceptUpdate(c.currentCatalog().cfg, data, revision)
			if e == nil {
				cfg, revision = next, rev
				if c.opt.Credentials != nil && (!bytes.Equal(saved.SignedNodes, cfg.SignedNodes) || !bytes.Equal(saved.Trust.Chain, cfg.Trust.Chain)) {
					proof, _, _, _, _ := xlink.DecodeUpdate(data)
					u := conf.Credentials{Cross: bytes.Clone(proof), Chain: cfg.Trust.Chain, Nodes: cfg.SignedNodes}
					if err := c.opt.Credentials(u); err == nil {
						saved = cfg
					} else {
						c.logf("профиль xlink применён в памяти, повторю сохранение через минуту: %v", err)
					}
				}
			} else {
				c.logf("xlink отклонил обновление профиля: %v", e)
			}
			c.catalogMu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
}
func (c *Client) fetchUpdate(ctx context.Context) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	live := c.currentCatalog()
	cfg := live.cfg
	path := xlink.Path{Key: c.hub.pub, Addr: c.origin(), Transport: 1}
	if main := c.routing.last(0); main.home.Addr.IsValid() {
		path = main.home
		path.Transport = 1
	}
	if !c.allowed(path.Addr) {
		return nil, provider.ErrCert
	}
	d := c.dialer(path, path, live.list)
	modes := live.modes(path.Key)
	if modes == 0 {
		return nil, provider.ErrCert
	}
	if modes == 2 {
		path.Transport = 2
	}
	nc, e := d.Dial(ctx, path)
	if e != nil && modes == 3 && cfg.Transport == "auto" {
		path.Transport = 2
		nc, e = d.Dial(ctx, path)
	}
	if e != nil {
		return nil, e
	}
	defer nc.Close()
	stop := context.AfterFunc(ctx, func() { nc.Close() })
	defer stop()
	session, e := noise.Connect(nc, d.Priv, d.Exit, d.SNI, d.Trust, noise.Channel{Mode: 1, Mask: provider.Link})
	if e != nil {
		return nil, e
	}
	defer session.Close()
	if e = session.Write(xlink.UpdateOp, 0, nil); e != nil {
		return nil, e
	}
	var data []byte
	for {
		f, b, e := session.Read()
		if e != nil || f.ID != 0 || len(data)+len(b) > xlink.UpdateMax || len(b) == 0 || len(b) > 8000 || !(f.Op == 34 || f.Op == 33 && len(b) == 8000) {
			return nil, noise.ErrChannel
		}
		data = append(data, b...)
		if f.Op == 34 {
			session.Write(4, 0, nil)
			return data, nil
		}
	}
}
func (c *Client) acceptUpdate(cfg *conf.Conf, data []byte, revision uint64) (*conf.Conf, uint64, error) {
	cross, chain, nodes, raw, e := xlink.DecodeUpdate(data)
	if e != nil {
		return nil, 0, e
	}
	u := conf.Credentials{Cross: bytes.Clone(cross), Chain: bytes.Clone(chain), Nodes: bytes.Clone(nodes)}
	current, _ := c.trust.Snapshot()
	base := *cfg
	base.Trust = current
	next, e := base.RoutingBase(nodes, current).WithCredentials(u, c.opt.Sec.Priv)
	if e != nil {
		return nil, 0, e
	}
	_, domain, _ := provider.SplitName(cfg.Peers[0].Name)
	now := uint64(time.Now().Unix())
	r, e := next.Trust.VerifyRevocations(raw, domain, now)
	if e != nil || r.Revision < revision {
		return nil, 0, provider.ErrCert
	}
	next.Trust = r.Apply(next.Trust, now)
	if next.Trust.IsRevoked(next.Trust.Root) {
		// XSR2 уже проверен. Не сохраняем профиль с запрещённым корнем,
		// но закрываем действующие сеансы, включая окно перехода.
		next.Trust.PreviousUntil = 0
		c.trust.Publish(next.Trust)
		return nil, 0, provider.ErrCert
	}
	d, err := xlink.Verify(next.SignedNodes, next.Trust, now)
	if err != nil {
		return nil, 0, err
	}
	carrier, err := transport.NewClientWithCA(next.TLSName, "", next.TLSCA)
	if err != nil {
		return nil, 0, err
	}
	if c.opt.SaveDirectory != nil && !bytes.Equal(next.SignedNodes, cfg.SignedNodes) && c.opt.Credentials == nil {
		if err := c.opt.SaveDirectory(next.SignedNodes); err != nil {
			c.logf("не удалось сохранить каталог: %v", err)
		}
	}
	c.catalog.Store(&catalog{next, carrier, d})
	c.trust.Publish(next.Trust)
	if !c.opt.FixedEndpoint && !c.opt.KillSwitch && c.opt.AllowEndpoint == nil && next.Peers[0].Pub == c.hub.pub && next.Peers[0].Endpoint == cfg.Peers[0].Endpoint {
		c.updatedPort.Store(uint32(next.Peers[0].EndpointPort))
	}
	return next, r.Revision, nil
}

// Сохраняем исходную цепочку до истечения согласованного срока.
// Продление сертификата не продлевает и не обрывает открытую сессию.
func (c *Client) watchTrust(ctx, generation context.Context, initial provider.Trust, peerChain []byte, ch noise.Channel, nc net.Conn) {
	need := ch.Mask
	if ch.Mode == noise.PathMode {
		need |= provider.Link
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-generation.Done():
		}
		next, g := c.trust.Snapshot()
		now := uint64(time.Now().Unix())
		next.Chain = initial.Chain
		_, localErr := next.Local(c.opt.Sec.Priv, false, need, now)
		_, peerErr := next.Verify(peerChain, ch.Peer.Key, true, need, now)
		if next.Root != initial.Root || localErr != nil || peerErr != nil {
			nc.Close()
			return
		}
		generation = g
	}
}
