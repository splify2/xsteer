package tun

import (
	"net/netip"
	"os"
	"syscall"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

func MarkTunnel(syscall.RawConn) error { return nil } // WFP сверяет путь программы

func LockDNS(name string, servers []string) error { return SetDNS(name, servers) }

// Динамический сеанс WFP: правила удаляются ядром при закрытии дескриптора.
// Разрешения действуют в своём подслое и не отменяют запреты других служб.
func LockNetwork(name string, endpoint netip.AddrPort) (func() error, error) {
	luid, err := luidOf(name)
	if err != nil {
		return nil, err
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	app, err := wf.AppID(exe)
	if err != nil {
		return nil, err
	}
	s, err := wf.New(&wf.Options{Name: "xsteer", Dynamic: true})
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			s.Close()
		}
	}()
	id, err := windows.GenerateGUID()
	if err != nil {
		return nil, err
	}
	sub := wf.SublayerID(id)
	if err := s.AddSublayer(&wf.Sublayer{ID: sub, Name: "xsteer", Weight: 0xff00}); err != nil {
		return nil, err
	}
	v4, v6 := wf.LayerALEAuthConnectV4, wf.LayerALEAuthConnectV6
	add := func(layer wf.LayerID, action wf.Action, weight uint64, conditions ...*wf.Match) error {
		id, err := windows.GenerateGUID()
		if err != nil {
			return err
		}
		return s.AddRule(&wf.Rule{ID: wf.RuleID(id), Name: "xsteer", Layer: layer, Sublayer: sub,
			Weight: weight, Conditions: conditions, Action: action})
	}
	eq := func(f wf.FieldID, value any) *wf.Match {
		return &wf.Match{Field: f, Op: wf.MatchTypeEqual, Value: value}
	}
	for _, layer := range []wf.LayerID{v4, v6} {
		if err := add(layer, wf.ActionPermit, 5, &wf.Match{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsAllSet, Value: uint32(1)}); err != nil {
			return nil, err
		}
	}
	if err := add(v4, wf.ActionPermit, 4, eq(wf.FieldIPLocalInterface, uint64(luid))); err != nil {
		return nil, err
	}
	if err := add(v4, wf.ActionPermit, 3, eq(wf.FieldALEAppID, app), eq(wf.FieldIPRemoteAddress, endpoint.Addr()), eq(wf.FieldIPRemotePort, endpoint.Port())); err != nil {
		return nil, err
	}
	if err := add(v4, wf.ActionPermit, 2, eq(wf.FieldIPProtocol, wf.IPProtoUDP), eq(wf.FieldIPLocalPort, uint16(68)), eq(wf.FieldIPRemotePort, uint16(67))); err != nil {
		return nil, err
	}
	for _, layer := range []wf.LayerID{v6, v4} {
		if err := add(layer, wf.ActionBlock, 1); err != nil {
			return nil, err
		}
	}
	ok = true
	return s.Close, nil
}
