package node

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"
)

type firewallCommand func(...string) (string, error)

func iptables(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "iptables", append([]string{"-w", "2"}, args...)...).Output()
	return string(out), err
}

// ACCEPT в базовой цепочке nft не отменяет DROP в последующей цепочке
// iptables. Используем DOCKER-USER только при наличии перехода из FORWARD.
func forwardChain(rules string) string {
	chain := ""
	for line := range strings.SplitSeq(rules, "\n") {
		switch line {
		case "-A FORWARD -j DOCKER-USER":
			return "DOCKER-USER"
		case "-P FORWARD DROP":
			chain = "FORWARD"
		}
	}
	return chain
}

func forwardRules(chain string, pool netip.Prefix) [][]string {
	return [][]string{
		{chain, "-i", tunName, "-s", pool.String(), "-m", "comment", "--comment", "xnode-nat", "-j", "ACCEPT"},
		{chain, "-o", tunName, "-d", pool.String(), "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-m", "comment", "--comment", "xnode-nat", "-j", "ACCEPT"},
	}
}

func allowForward(run firewallCommand, pool netip.Prefix) (func() error, error) {
	var added [][]string
	remove := func() error {
		var err error
		for _, rule := range added {
			_, e := run(append([]string{"-D"}, rule...)...)
			err = errors.Join(err, e)
		}
		return err
	}
	list, err := run("-S", "FORWARD")
	chain := forwardChain(list)
	if err != nil || chain == "" {
		// В пространстве имён с одним nftables iptables может отсутствовать.
		return remove, nil
	}
	op := "-I"
	if chain == "FORWARD" {
		// Разрешаем перед политикой DROP, сохраняя явные запреты хоста.
		op = "-A"
	}
	for _, rule := range forwardRules(chain, pool) {
		if _, err := run(append([]string{"-C"}, rule...)...); err == nil {
			continue
		}
		if _, err := run(append([]string{op}, rule...)...); err != nil {
			rollback := remove()
			added = nil
			return remove, errors.Join(err, rollback)
		}
		added = append(added, rule)
	}
	return remove, nil
}

func forwardingBlocked(pool netip.Prefix) bool {
	b, err := os.ReadFile(forwarding)
	if err == nil && strings.TrimSpace(string(b)) != "1" {
		return true
	}
	list, err := iptables("-S", "FORWARD")
	if chain := forwardChain(list); err == nil && chain != "" {
		for _, rule := range forwardRules(chain, pool) {
			if _, e := iptables(append([]string{"-C"}, rule...)...); e != nil {
				return true
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	raw, _ := exec.CommandContext(ctx, "nft", "-j", "list", "chains").Output()
	return otherForwardDrop(raw, err == nil)
}

func otherForwardDrop(raw []byte, checkedIPTables bool) bool {
	var rules struct {
		NFTables []struct {
			Chain struct{ Family, Table, Name, Hook, Policy string }
		}
	}
	if json.Unmarshal(raw, &rules) != nil {
		return false
	}
	for _, item := range rules.NFTables {
		c := item.Chain
		if checkedIPTables && c.Family == "ip" && c.Table == "filter" && c.Name == "FORWARD" {
			continue
		}
		if (c.Family == "ip" || c.Family == "inet") && c.Hook == "forward" && c.Policy == "drop" {
			return true
		}
	}
	return false
}
