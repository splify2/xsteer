// Package appvpn выбирает путь пакета без зависимости от Windows и драйвера.
package appvpn

import (
	"strings"
	"sync"
	"unicode"
)

type Mode string

const (
	Only   Mode = "only"
	Except Mode = "except"
)

type Process struct {
	PID, Parent uint32
	Born        uint64
	Path        string
}
type Lookup func(uint32) (Process, bool)

func Name(path string) string { return path[strings.LastIndexByte(path, '\\')+1:] }

func ValidEXE(s string, allowName bool) bool {
	if len(s) < 5 || len(s) > 512 || !strings.EqualFold(s[len(s)-4:], ".exe") || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return false
	}
	if len(s) >= 3 && s[1:3] == ":\\" && ('A' <= s[0] && s[0] <= 'Z' || 'a' <= s[0] && s[0] <= 'z') {
		s = s[3:]
	} else if !allowName || strings.Contains(s, `\`) {
		return false
	}
	if strings.ContainsAny(s, `:/|*?"<>`) || len(Name(s)) < 5 {
		return false
	}
	for _, part := range strings.Split(s, `\`) {
		if len(part) == 0 || strings.TrimSpace(part) != part || strings.HasSuffix(part, ".") {
			return false
		}
	}
	return true
}

type Rules struct {
	Mode     Mode
	Apps     []string
	Children bool
	selected *sync.Map // PID → время создания. Общая для WFP и читателей WinDivert.
}

func NewRules(mode Mode, apps []string, children bool) Rules {
	r := Rules{Mode: mode, Apps: apps, Children: children}
	if children {
		r.selected = new(sync.Map)
	}
	return r
}

// Selected проверяет время создания на каждом шаге. Повторно выданный
// системе PID уже не принадлежит родителю этого процесса.
func (r Rules) Selected(p Process, lookup Lookup) bool {
	original := p
	for range 64 {
		if r.selected != nil {
			if born, ok := r.selected.Load(p.PID); ok && born == p.Born {
				if original.PID != p.PID {
					r.selected.Store(original.PID, original.Born)
				}
				return true
			}
		}
		for _, s := range r.Apps {
			if strings.EqualFold(s, p.Path) || strings.EqualFold(s, Name(p.Path)) {
				if r.selected != nil {
					r.selected.Store(original.PID, original.Born)
				}
				return true
			}
		}
		if !r.Children || p.Parent == 0 || p.Parent == p.PID || lookup == nil {
			break
		}
		parent, ok := lookup(p.Parent)
		if !ok || parent.PID != p.Parent || parent.Born == 0 || parent.Born >= p.Born {
			break
		}
		p = parent
	}
	return false
}

type Action uint8

const (
	Drop Action = iota
	Direct
	Tunnel
	DNS
	TooBig
)

func (r Rules) Route(pid uint32, lookup Lookup) Action {
	p, ok := lookup(pid)
	if !ok || p.PID != pid || p.Path == "" {
		return Drop
	}
	if r.Selected(p, lookup) == (r.Mode == Only) {
		return Tunnel
	}
	return Direct
}

// Paths раскрывает имена и потомков для WFP, которому нужен полный путь.
// Указанный явно EXE защищён и до первого запуска.
func (r Rules) Paths(processes []Process) []string {
	var paths []string
	add := func(path string) {
		for _, prev := range paths {
			if strings.EqualFold(path, prev) {
				return
			}
		}
		paths = append(paths, path)
	}
	for _, path := range r.Apps {
		if ValidEXE(path, false) {
			add(path)
		}
	}
	index := make(map[uint32]Process, len(processes))
	for _, p := range processes {
		index[p.PID] = p
	}
	if r.selected != nil {
		r.selected.Range(func(pid, born any) bool {
			if p, ok := index[pid.(uint32)]; !ok || p.Born != born {
				r.selected.CompareAndDelete(pid, born)
			}
			return true
		})
	}
	lookup := func(pid uint32) (Process, bool) { p, ok := index[pid]; return p, ok }
	for _, p := range processes {
		if r.Selected(p, lookup) && ValidEXE(p.Path, false) {
			add(p.Path)
		}
	}
	return paths
}
