package node

import (
	"errors"
	"os/exec"

	"github.com/splify2/xsteer/internal/qos"
)

func (n *Node) TrafficRules() []qos.Rule {
	if rules := n.classRules.Load(); rules != nil {
		return *rules
	}
	return nil
}
func (n *Node) BulkPaths() int { return n.cfg.BulkPaths }

func (n *Node) ObserveClasses(s qos.Stats) {
	n.mu.Lock()
	defer n.mu.Unlock()
	m := n.stats[n.id]
	m.Classes = s
	n.stats[n.id] = m
}
func (n *Node) setupQueue(name string) error {
	if n.cfg.Queue == "" {
		return nil
	}
	if n.cfg.Egress != "nat" || (n.cfg.Queue != "fq" && n.cfg.Queue != "prio") {
		return errors.New("XNODE_QUEUE требует NAT и fq или prio")
	}
	return exec.Command("tc", "qdisc", "replace", "dev", name, "root", n.cfg.Queue).Run()
}
