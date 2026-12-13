package main

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/splify2/xsteer/internal/appvpn"
	"github.com/splify2/xsteer/internal/desktop"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
)

func milliseconds(d time.Duration) *int64 {
	if d <= 0 {
		return nil
	}
	ms := max(1, d.Round(time.Millisecond).Milliseconds())
	return &ms
}

func (a *app) selected() (desktop.Profile, bool) {
	if len(a.vault.Profiles) == 0 || a.joining {
		return desktop.Profile{}, false
	}
	return a.vault.Profiles[a.vault.Current], true
}

func (a *app) save(v desktop.Vault) error {
	if err := a.store.Save(v); err != nil {
		return err
	}
	a.vault = v
	return a.refresh()
}

func (a *app) replace(p desktop.Profile) error {
	v := a.vault
	v.Profiles = slices.Clone(v.Profiles)
	v.Profiles[v.Current] = p
	return a.save(v)
}

// Повторно разбираем профиль и проверяем подпись XSN5 при изменении
// хранилища, а не при каждом измерении скорости.
func (a *app) refresh() error {
	s := &a.view
	s.Profile = nil
	s.Servers = []serverInfo{{ID: "auto", Name: "Автоматически"}}
	s.Server = "auto"
	s.Mode, s.ModeHint = "all", ""
	s.Options = options{Rate: "0", Transport: "auto", Autostart: s.Options.Autostart, V6: true}
	a.directory = xlink.Directory{}
	p, ok := a.selected()
	if !ok {
		return nil
	}
	cfg, sec, err := p.Open()
	if err != nil {
		return err
	}
	defer sec.Wipe()
	a.modern = cfg.Provider
	a.directory, _ = xlink.Verify(cfg.SignedNodes, cfg.Trust, uint64(time.Now().Unix()))
	name, _ := os.Hostname()
	info := &profileInfo{Network: p.Name, Device: name, Until: "—", Pending: p.AwaitingAddress}
	info.Guest = cfg.Provider && len(cfg.Trust.Chain) == 0 && !p.AwaitingAddress && cfg.TokenLabel != ""
	if chain, e := provider.ParseChain(cfg.Trust.Chain); e == nil {
		info.Until = time.Unix(int64(chain[len(chain)-1].End), 0).Local().Format("02.01.2006")
	}
	s.Profile = info
	if !p.AutoNode {
		s.Server = p.Nodes[p.Selected].Endpoint
	}
	policy := p.Policy
	if policy.Mode != "" {
		s.Mode = string(policy.Mode)
	} else if !policy.Full {
		s.ModeHint = "VPN действует для подсетей из профиля"
		if len(policy.Apps) > 0 {
			s.ModeHint = "В профиле настроен SOCKS5 для приложений"
		}
	}
	o := &s.Options
	o.LockKill = policy.Mode != ""
	o.Kill = policy.Kill || o.LockKill
	o.LockV6 = o.Kill || !policy.Full
	o.V6 = o.LockV6 || !policy.AllowIPv6
	if !cfg.Provider {
		o.Transport = "tcp"
	} else if cfg.Transport != "" {
		o.Transport = cfg.Transport
	}
	if cfg.ReceiveKbps != 0 {
		o.Rate = desktop.ReceiveText(cfg.ReceiveKbps)
	}
	a.servers(p)
	return nil
}

func (a *app) servers(p desktop.Profile) {
	rows := p.Servers(a.directory, a.latency)
	a.view.Servers = a.view.Servers[:1]
	for _, r := range rows[1:] {
		host := p.Nodes[r.Index].Endpoint
		a.view.Servers = append(a.view.Servers, serverInfo{ID: host, Name: r.Name, Country: r.Country, Host: host, RTT: milliseconds(r.RTT)})
	}
}

func (a *app) applyStatus(st desktop.Status, err error, now time.Time) {
	old := a.status
	a.serviceErr = err
	a.view.RX, a.view.TX = nil, nil
	if err != nil {
		a.sample = time.Time{}
		return
	}
	a.status = st
	if st.Error != "" {
		a.serviceErr = errors.New(st.Error)
	}
	if a.serviceErr == nil {
		a.dismissed = ""
	}
	if st.Connected && old.Connected && st.Endpoint == old.Endpoint && !a.sample.IsZero() && now.After(a.sample) && st.Received >= old.Received && st.Sent >= old.Sent {
		scale := 8 / now.Sub(a.sample).Seconds()
		rx, tx := float64(st.Received-old.Received)*scale, float64(st.Sent-old.Sent)*scale
		a.view.RX, a.view.TX = &rx, &tx
	}
	a.sample = now
	p, ok := a.selected()
	if !ok || !st.Active {
		return
	}
	if st.Credentials != nil && (old.Credentials == nil || !bytes.Equal(st.Credentials.Chain, old.Credentials.Chain) || !bytes.Equal(st.Credentials.Nodes, old.Credentials.Nodes)) {
		if next, e := p.UpdateCredentials(*st.Credentials); e == nil {
			if e = a.replace(next); e != nil {
				a.problem = e
				return
			}
			p = next
		}
	}
	if len(st.Directory) > 0 && !bytes.Equal(old.Directory, st.Directory) {
		if next, e := p.ApplyDirectory(st.Directory); e == nil {
			if e = a.replace(next); e != nil {
				a.problem = e
			}
		}
	}
}

func (a *app) snapshot() uiState {
	s := a.view
	st := a.status
	s.Conn = "off"
	s.Locked = a.connecting != nil || st.Active || a.submitting
	s.Stopping = st.Stopping
	if s.Locked {
		s.Conn = "wait"
	}
	if st.Connected && !st.Stopping && a.serviceErr == nil {
		s.Conn = "on"
	}
	s.Join.Busy = a.importing
	s.Join.QR = a.qr != ""
	if st.Active && st.Endpoint != "" {
		s.Node = &st.Endpoint
		s.RTT = milliseconds(time.Duration(st.Path.RTTUS) * time.Microsecond)
		s.Reroute = st.Path.Reroute
		if st.Path.Relay != "" {
			// В старых профилях идентификатор сервера — сам адрес.
			id := st.Path.Relay
			for _, n := range a.directory.Nodes {
				if n.Addr.String() == st.Path.Relay && n.Name != "" {
					id = n.Name
					break
				}
			}
			if id != st.Endpoint && slices.ContainsFunc(s.Servers, func(r serverInfo) bool { return r.ID == id }) {
				s.Relay = &id
			}
		}
		if i := slices.IndexFunc(s.Servers, func(r serverInfo) bool { return r.ID == st.Endpoint }); i >= 0 && s.RTT != nil {
			s.Servers = slices.Clone(s.Servers)
			s.Servers[i].RTT = s.RTT
		}
	}
	s.Log = append([]string{}, st.Log...)
	if st.Error != "" {
		s.Log = append(s.Log, st.Error)
	}
	err := a.problem
	if err == nil && s.Profile != nil && a.serviceErr != nil && a.dismissed != a.serviceErr.Error() && !s.Profile.Guest && !s.Profile.Pending && a.connecting == nil {
		err = a.serviceErr
	}
	if err != nil {
		// Ошибка выбора файла или проверки обновления не меняет статус VPN.
		s.Error = &notice{
			Text: desktop.FriendlyError(err), More: err.Error(),
			Local: a.serviceErr == nil || err.Error() != a.serviceErr.Error(),
		}
	}
	s.Apps = []program{}
	if p, ok := a.selected(); ok {
		s.Apps = a.programs(p.Policy.Apps)
	}
	return s
}

func (a *app) programs(checked []string) []program {
	rows := make([]program, 0, len(a.running)+len(checked))
	seen := make(map[string]bool)
	add := func(path string, on bool) {
		k := strings.ToLower(path)
		if seen[k] {
			return
		}
		seen[k] = true
		item := a.running[k]
		item.Path, item.On = path, on
		if item.Name == "" {
			item.Name = appvpn.Name(path)
		}
		rows = append(rows, item)
	}
	for _, p := range checked {
		add(p, true)
	}
	for _, p := range a.added {
		add(p, false)
	}
	for _, p := range a.running {
		add(p.Path, false)
	}
	slices.SortFunc(rows, func(x, y program) int {
		if x.On != y.On {
			if x.On {
				return -1
			}
			return 1
		}
		if n := strings.Compare(strings.ToLower(x.Name), strings.ToLower(y.Name)); n != 0 {
			return n
		}
		return strings.Compare(x.Path, y.Path)
	})
	return rows
}
