package node

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"time"

	"github.com/splify2/xsteer/noise"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/transport"
	"github.com/splify2/xsteer/xlink"
)

const signDirectory = 44

// Публичный проброс порта независим от слушателя и адреса управления.
func (m Member) public() xlink.Node {
	addr := m.Address
	if m.Port != 0 {
		addr = netip.AddrPortFrom(addr.Addr(), m.Port)
	}
	rate := m.LinkKbps
	if m.Override != 0 {
		rate = m.Override
	}
	return xlink.Node{DisplayName: m.DisplayName, Country: m.Country, Key: m.Key, Addr: addr, Modes: 3, Name: m.Name, Tunnel: m.Tunnel, IPv4: m.IPv4, IPv6: m.IPv6, Rate: rate, Load: m.Load}
}

func (n *Node) LinkKbps() uint32 {
	n.mu.Lock()
	defer n.mu.Unlock()
	m := n.data.Network.member(n.id)
	if m.Override != 0 {
		return m.Override
	}
	if v := n.stats[n.id].LinkKbps; v != 0 {
		return v
	}
	return m.LinkKbps
}

func (n *Node) measure(ctx context.Context) {
	n.mu.Lock()
	s := n.data.Network
	trust, priv := n.trust(&s), n.data.Private
	n.mu.Unlock()
	if len(s.Members) < 2 {
		return
	}
	var peak uint32
	// Начинаем с соседа по кольцу, чтобы все пробы не сходились на главной.
	for i, tried := 1, 0; i < len(s.Members) && tried < 3; i++ {
		m := s.Members[(s.index.members[n.id]+i)%len(s.Members)]
		if m.Disabled {
			continue
		}
		tried++
		carrier, e := transport.NewClientWithCA(m.ServerName, "", s.TLSCA)
		if e != nil {
			continue
		}
		d := xlink.Dialer{Carrier: carrier, Priv: priv, Exit: m.Key, Trust: trust}
		path := xlink.Path{Key: m.Key, Addr: m.public().Addr, Transport: 1}
		if rate, err := d.MeasureUplink(ctx, path); err == nil {
			peak = max(peak, rate)
		} else if ctx.Err() == nil {
			// Во время поэтапного обновления сосед может знать только ProbeOp.
			if q, _, err := d.Probe(ctx, path, true, xlink.Report{}); err == nil {
				peak = max(peak, q.Rate)
			}
		}
	}
	if peak > 0 {
		n.mu.Lock()
		v := n.stats[n.id]
		v.LinkKbps = peak
		v.Probed = now()
		n.stats[n.id] = v
		n.mu.Unlock()
	}
}

type directoryReply struct {
	Signed, Roster []byte
	Parents        [][]byte
}

func (s *Network) refreshDirectory(k Key) error {
	for i := range s.Members {
		m := &s.Members[i]
		if len(m.Parent) < provider.Size {
			return denied
		}
		if be.Uint64(m.Parent[16:]) != s.RootUntil && be.Uint64(m.Parent[16:]) <= uint64(time.Now().Add(provider.HubTTL).Unix()) {
			if err := s.provision(k, m); err != nil {
				return err
			}
		}
	}
	return s.sign(k)
}

// Операция 44 меняет только публичные порты, видимость и метрики.
// Главная берёт ключи, адреса и имена из своего проверенного снимка.
func (n *Node) signDirectory(x *noise.Session, s Network, p []byte) {
	if s.Main != n.id || len(p) != 8+12*len(s.Members) || be.Uint64(p) != s.Revision {
		return
	}
	s = s.clone()
	for i := range s.Members {
		b := p[8+12*i:]
		m := &s.Members[i]
		if b[2] > 1 || b[3] > 100 {
			return
		}
		m.Port, m.Disabled, m.Load, m.LinkKbps, m.Override = be.Uint16(b), b[2] != 0, b[3], be.Uint32(b[4:]), be.Uint32(b[8:])
	}
	n.mu.Lock()
	k, err := n.root()
	n.mu.Unlock()
	if err != nil || s.refreshDirectory(k) != nil {
		return
	}
	answer := directoryReply{Signed: s.Signed, Roster: s.Roster}
	for _, m := range s.Members {
		answer.Parents = append(answer.Parents, m.Parent)
	}
	b, _ := json.Marshal(answer)
	sendParts(x, b)
}

func (n *Node) publishDirectory(s *Network) error {
	if n.id == s.Main {
		k, e := n.root()
		if e != nil {
			return e
		}
		return s.refreshDirectory(k)
	}
	p := be.AppendUint64(nil, s.Revision)
	for _, m := range s.Members {
		p = be.AppendUint16(p, m.Port)
		p = append(p, 0, m.Load)
		if m.Disabled {
			p[len(p)-2] = 1
		}
		p = be.AppendUint32(p, m.LinkKbps)
		p = be.AppendUint32(p, m.Override)
	}
	raw, e := meshRPC(*s.member(s.Main), s.TLSCA, n.data.Private, n.trust(s), signDirectory, p)
	var answer directoryReply
	if e != nil || json.Unmarshal(raw, &answer) != nil || len(answer.Parents) != len(s.Members) {
		return denied
	}
	s.Serial++
	s.Signed, s.Roster = answer.Signed, answer.Roster
	for i, parent := range answer.Parents {
		s.Members[i].Parent = parent
	}
	return s.validate()
}
func (n *Node) updateDirectory(s *Network, at time.Time) bool {
	due := be.Uint64(s.Signed[12:]) != s.RootUntil && be.Uint64(s.Signed[12:]) <= uint64(at.Add(provider.DirectoryRenew).Unix()) || be.Uint64(s.Signed[12:])-be.Uint64(s.Signed[4:]) > uint64(provider.DirectoryTTL/time.Second)
	for i := range s.Members {
		m := &s.Members[i]
		v := n.stats[m.ID]
		if v.LinkKbps != 0 && v.LinkKbps != m.LinkKbps {
			m.LinkKbps = v.LinkKbps
			due = true
		}
		if (m.ID == n.id || now()-v.Seen < 12) && v.Load >= 0 && v.Load <= 100 && byte(v.Load) != m.Load {
			m.Load = byte(v.Load)
			due = true
		}
		if be.Uint64(m.Parent[16:]) != s.RootUntil && be.Uint64(m.Parent[16:]) <= uint64(at.Add(provider.HubTTL).Unix()) {
			due = true
		}
	}
	return due
}
func (n *Node) maintain(ctx context.Context) {
	timer := time.NewTicker(time.Minute)
	defer timer.Stop()
	var next time.Time
	for {
		if !time.Now().Before(next) {
			n.measure(ctx)
			n.mu.Lock()
			next = time.Now().Add(provider.Day)
			if n.stats[n.id].Probed == 0 {
				next = time.Now().Add(time.Minute)
			}
			n.mu.Unlock()
		}
		n.maintenance()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
}
func (n *Node) maintenance() {
	n.mu.Lock()
	s := n.data.Network
	n.trust(&s)
	if n.id != s.Manager {
		n.mu.Unlock()
		return
	}
	s.Members = slices.Clone(s.Members)
	due := n.updateDirectory(&s, time.Now())
	n.revocations(&s)
	deadline := uint64(time.Now().Add(provider.DeviceRenew).Unix())
	renew := slices.ContainsFunc(s.Devices, func(d Device) bool { return s.renewable(&d, deadline) })
	n.mu.Unlock()
	if renew {
		n.change("система", "Продление устройств", "", func(s *Network) error { return n.renewDevices(s, false) })
	}
	if due {
		n.change("система", "Обновление каталога и издателей", "", func(s *Network) error {
			n.updateDirectory(s, time.Now())
			return n.publishDirectory(s)
		})
	}
}
