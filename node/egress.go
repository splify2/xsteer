package node

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/splify2/xsteer/hub"
	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
)

const tunName = "xnode0"
const forwarding = "/proc/sys/net/ipv4/ip_forward"

func (c *Config) configureEgress() error {
	if c.BulkPaths < 0 || c.BulkPaths > 4 {
		return errors.New("BulkPaths должен быть от 0 до 4")
	}
	if c.DSCP != "" && c.DSCP != "EF" && c.DSCP != "AF41" {
		return errors.New("XNODE_DSCP требует EF или AF41")
	}
	if c.Queue != "" && c.Queue != "fq" && c.Queue != "prio" {
		return errors.New("XNODE_QUEUE требует fq или prio")
	}
	if c.Egress == "" {
		c.Egress = "off"
		if runtime.GOOS == "linux" && capable() {
			c.Egress = "nat"
		}
	}
	if c.Egress != "off" && c.Egress != "nat" {
		return fmt.Errorf("неверный XNODE_EGRESS")
	}
	if c.Pool != "" {
		p, e := netip.ParsePrefix(c.Pool)
		if e != nil || !xlink.ValidPool(p) {
			return fmt.Errorf("неверный XNODE_POOL")
		}
	}
	return nil
}
func capable() bool {
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		return false
	}
	for _, name := range []string{"ip", "nft"} {
		if _, err := exec.LookPath(name); err != nil {
			return false
		}
	}
	b, _ := os.ReadFile("/proc/self/status")
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "CapEff:"); ok {
			bits, _ := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			return bits&(1<<12) != 0
		}
	}
	return false
}

var legacyPool = netip.MustParsePrefix("10.76.0.0/15")

func (s *Network) capacity() int {
	if !s.Pool.Addr().Is4() || s.Pool.Bits() < 8 || s.Pool.Bits() > 29 {
		return 0
	}
	return min(hub.DeviceSlots, (1<<(32-s.Pool.Bits()))-3)
}
func (s *Network) address(slot int) uint32 {
	if s.Pool == legacyPool {
		return deviceIP(slot)
	}
	return be.Uint32(s.Pool.Addr().AsSlice()) + 2 + uint32(slot)
}
func (s *Network) prefix(slot int) string {
	var a [4]byte
	be.PutUint32(a[:], s.address(slot))
	return netip.PrefixFrom(netip.AddrFrom4(a), s.Pool.Bits()).String()
}

var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("224.0.0.0/3"),
	netip.MustParsePrefix("168.63.129.16/32"),
}

func publicIP(a netip.Addr) bool {
	if !a.Is4() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

func natRules(pool netip.Prefix, connected ...netip.Prefix) string {
	var direct strings.Builder
	for _, p := range connected {
		if p.Addr().Is4() && p.Bits() > 0 {
			fmt.Fprintf(&direct, "  iifname \"%s\" ip daddr %s drop\n", tunName, p.Masked())
		}
	}
	var denied []string
	for _, p := range nonPublic {
		denied = append(denied, p.String())
	}
	return fmt.Sprintf(`create table inet xnode
table inet xnode {
 chain input {
  type filter hook input priority -10; policy accept;
  iifname "%[1]s" drop
 }
 chain forward {
  type filter hook forward priority -10; policy accept;
  iifname "%[1]s" meta nfproto != ipv4 drop
  iifname "%[1]s" ip saddr != %[2]s drop
  iifname "%[1]s" ip daddr { %[3]s } drop
%[4]s  iifname "%[1]s" ct state invalid drop
  oifname "%[1]s" ct state established,related ip daddr %[2]s accept
  oifname "%[1]s" drop
  iifname "%[1]s" ip saddr %[2]s accept
 }
 chain postrouting {
  type nat hook postrouting priority srcnat; policy accept;
  iifname "%[1]s" ip saddr %[2]s masquerade
 }
}
`, tunName, pool, strings.Join(denied, ", "), direct.String())
}

func installNAT(pool netip.Prefix) (func() error, error) {
	prev, err := os.ReadFile(forwarding)
	if err != nil {
		return nil, err
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var connected []netip.Prefix
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil || !p.Addr().Is4() {
			continue
		}
		if p.Overlaps(pool) {
			return nil, fmt.Errorf("XNODE_POOL пересекается с адресом интерфейса %s", p)
		}
		connected = append(connected, p)
	}
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(natRules(pool, connected...))
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("nft: %w %s", err, out)
	}
	change := strings.TrimSpace(string(prev)) != "1"
	remove := func() error { return exec.Command("nft", "delete", "table", "inet", "xnode").Run() }
	if change {
		if err := os.WriteFile(forwarding, []byte("1\n"), 0); err != nil {
			remove()
			return nil, err
		}
	}
	undo, err := allowForward(iptables, pool)
	if err != nil {
		log.Print("Не удалось разрешить пересылку для xnode0, проверьте DOCKER-USER и FORWARD")
	}
	return func() error {
		err := undo()
		if change {
			err = errors.Join(err, os.WriteFile(forwarding, prev, 0))
		}
		return errors.Join(err, remove())
	}, nil
}

type usage struct {
	Delivery xlink.Delivery
	measured int64
	Up, Down uint64
	credit   int
	last     time.Time
}

func (u *usage) account(size, kbps int, download bool, at time.Time) bool {
	if kbps > 0 {
		rate := kbps * 125
		burst := max(rate, 1500)
		if u.last.IsZero() {
			u.credit = burst
			u.last = at
		}
		if dt := at.Sub(u.last); dt >= time.Millisecond {
			u.credit = min(burst, u.credit+int(dt.Seconds()*float64(rate)))
			u.last = at
		}
		if size > u.credit {
			return false
		}
		u.credit -= size
	}
	if download {
		u.Down += uint64(size)
	} else {
		u.Up += uint64(size)
	}
	return true
}

// Проверка повторяется и у уже подключённого устройства после изменения политики.
func (n *Node) Allow(slot int, p []byte, download, internet bool) bool {
	if !ipv4(p) {
		return false
	}
	if internet {
		if n.cfg.Egress != "nat" {
			return false
		}
		off := 16
		if download {
			off = 12
		}
		if !publicIP(netip.AddrFrom4([4]byte(p[off:]))) {
			return false
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	s := &n.data.Network
	if !s.activeDevice(slot, n.id) {
		return false
	}
	d := s.Devices[slot]
	if internet && !d.Egress {
		return false
	}
	u := n.traffic[d.ID]
	ok := u.account(len(p), d.Kbps, download, time.Now())
	n.traffic[d.ID] = u
	return ok
}
func ipv4(p []byte) bool {
	return len(p) >= 20 && p[0] == 0x45 && int(be.Uint16(p[2:])) == len(p)
}
func (s *Network) activeDevice(i int, node string) bool {
	if i < 0 || i >= len(s.Devices) {
		return false
	}
	d := s.Devices[i]
	t := s.token(d.Token)
	return !d.Revoked && len(d.Chain) > 0 && s.allows(t, node) && t.Rights&provider.Tun != 0
}

// XTUN и все работники xdown списывают байты из одного бюджета.
// У файла есть возможность дождаться пополнения вне блокировки ноды.
func (n *Node) WaitFile(ctx context.Context, key Key, size int) error {
	for size > 0 {
		n.mu.Lock()
		d := n.data.Network.device(key)
		if d == nil || d.Revoked {
			n.mu.Unlock()
			return net.ErrClosed
		}
		u := n.traffic[d.ID]
		rate := d.Kbps * 125
		part := size
		at := time.Now()
		if rate > 0 {
			part = min(size, max(1, rate/10))
			if u.last.IsZero() {
				u.last = at
			}
		}
		ok := u.account(part, d.Kbps, true, at)
		n.traffic[d.ID] = u
		n.mu.Unlock()
		if ok {
			size -= part
			continue
		}
		wait := max(time.Millisecond, time.Duration(part-u.credit)*time.Second/time.Duration(rate))
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return nil
}

func (n *Node) DeviceKbps(key Key) uint32 {
	n.mu.Lock()
	defer n.mu.Unlock()
	if d := n.data.Network.device(key); d != nil && d.Kbps > 0 {
		return uint32(d.Kbps)
	}
	return 0
}

func (n *Node) ObserveDelivery(key Key, v xlink.Delivery) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if d := n.data.Network.device(key); d != nil && !d.Revoked {
		n.recordDelivery(d.ID, v)
	}
}

func (n *Node) recordDelivery(id string, v xlink.Delivery) {
	u := n.traffic[id]
	if v.Delivered == 0 && now()-u.measured < 10 {
		return
	}
	u.Delivery, u.measured = v, now()
	n.traffic[id] = u
}
