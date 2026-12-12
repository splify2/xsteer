//go:build linux && !android

package tun

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const tunnelMark = 0x58535452

func MarkTunnel(raw syscall.RawConn) error {
	var markErr error
	err := raw.Control(func(fd uintptr) {
		markErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, tunnelMark)
	})
	return errors.Join(err, markErr)
}

// Одна транзакция, отдельная таблица на запуск. В правила попадают только
// числа, проверенный IPv4 и случайный идентификатор, без подстановки имени TUN.
func LockNetwork(name string, endpoint netip.AddrPort) (func() error, error) {
	dev, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	table := "xsteer_" + rand.Text()
	rules := fmt.Sprintf(`table inet %s {
 chain out {
  type filter hook output priority filter; policy drop;
  oifname "lo" accept
  meta nfproto ipv4 meta oif %d accept
  meta mark %d ip daddr %s meta l4proto { tcp, udp } th dport %d accept
  meta nfproto ipv4 udp sport 68 udp dport 67 accept
 }
}`, table, dev.Index, tunnelMark, endpoint.Addr(), endpoint.Port())
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rules + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("установка Kill Switch: %w: %s", err, out)
	}
	return func() error { return run("nft", "delete", "table", "inet", table) }, nil
}

// Привязка DNS только к интерфейсу туннеля. /etc/resolv.conf не меняем.
func LockDNS(name string, servers []string) error {
	if err := run(append([]string{"resolvectl", "dns", name}, servers...)...); err != nil {
		return err
	}
	if err := run("resolvectl", "domain", name, "~."); err != nil {
		_ = run("resolvectl", "revert", name)
		return err
	}
	return nil
}
