package node

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/service"
	"github.com/splify2/xsteer/transport"
	"github.com/splify2/xsteer/xlink"
)

const replicate = 50

func (n *Node) replicate(hash, target, src string) error {
	b, e := hex.DecodeString(hash)
	if e != nil || len(b) != 32 {
		return denied
	}
	n.mu.Lock()
	s := n.data.Network
	m := s.member(target)
	if m == nil || m.ID == n.id || s.Manager != n.id {
		n.mu.Unlock()
		return denied
	}
	remote, trust, priv := *m, n.trust(&s), n.data.Private
	n.mu.Unlock()
	if _, e = os.Stat(n.path("objects/" + hash + ".pub")); e != nil {
		return denied
	}
	files, _ := filepath.Glob(filepath.Join(n.path("objects"), "*.update"))
	for _, file := range files {
		raw, e := os.ReadFile(file)
		if r, err := service.VerifyRelease(raw, n.cfg.UpdateKey); e == nil && err == nil && r.ID == Key(b) {
			b = append(b, raw...)
			break
		}
	}
	nc, e := dialMember(context.Background(), remote, s.TLSCA, 3*time.Second)
	if e != nil {
		return e
	}
	defer nc.Close()
	session, e := noise.Connect(nc, priv, remote.Key, "", trust, noise.Channel{Mode: noise.Mesh, Mask: provider.Link})
	if e != nil {
		return e
	}
	defer session.Close()
	nc.SetDeadline(time.Now().Add(2 * time.Minute))
	if e = session.Write(replicate, 0, b); e != nil {
		return e
	}
	f, p, e := session.Read()
	if e != nil || f.Op != unchanged || f.ID != 0 || len(p) != 0 {
		return denied
	}
	return n.change("администратор", "Реплика xdown · "+hash+" · "+remote.ID, src, func(*Network) error { return nil })
}
func (n *Node) receiveReplica(ctx context.Context, m Member, s Network, b []byte) error {
	if len(b) < 32 {
		return denied
	}
	carrier, e := transport.NewClientWithCA(m.ServerName, "", s.TLSCA)
	if e != nil {
		return e
	}
	trust := provider.Trust{Root: s.Root, Names: s.index.names, Blocked: s.index.blocked}
	d := xlink.Dialer{Carrier: carrier, Trust: trust, Exit: m.Key}
	src := service.Direct(d, xlink.Path{Key: m.Key, Addr: m.Address, Transport: 1}, false)
	dir, e := os.MkdirTemp(n.cfg.Dir, ".replica-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "blob")
	if e = service.Fetch(ctx, []service.Source{src}, fmt.Sprintf("%x", b[:32]), path, service.Options{Jobs: 4}); e != nil {
		return e
	}
	if len(b) > 32 {
		r, e := service.VerifyRelease(b[32:], n.cfg.UpdateKey)
		if e != nil || r.ID != Key(b) {
			return denied
		}
		return service.PublishUpdate(n.path("objects"), path, b[32:], n.cfg.UpdateKey)
	}
	_, e = service.Publish(n.path("objects"), path)
	return e
}
