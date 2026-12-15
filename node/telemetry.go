package node

import (
	"cmp"
	"net/netip"
	"slices"
	"time"

	"github.com/splify2/xsteer/provider"
	"github.com/splify2/xsteer/xlink"
)

const pathTTL = 12 // секунды, включая доставку на управляющую ноду

// Отдельный снимок устройства. Ни один его показатель не входит в
// LinkKbps, Load, подпись каталога или стоимость пути другого клиента.
type devicePath struct {
	At                int64
	Reason            xlink.Reason `json:",omitempty"`
	Exit              string
	Entry             netip.AddrPort
	Transport         uint32
	Sample            xlink.Sample
	Class, Confidence uint32
	Events            []xlink.Switch `json:",omitempty"`
}

type telemetry struct {
	devicePath
	detector xlink.Detector
	sent     int64
	reported int64
}

func (n *Node) pathFor(id string) *telemetry {
	if n.paths == nil {
		n.paths = make(map[string]*telemetry)
	}
	if n.paths[id] == nil {
		n.paths[id] = new(telemetry)
	}
	return n.paths[id]
}

func (p *devicePath) add(event xlink.Switch) {
	if !event.Valid() || slices.Contains(p.Events, event) {
		return
	}
	p.Events = append(p.Events, event)
	slices.SortStableFunc(p.Events, func(a, b xlink.Switch) int { return cmp.Compare(b.At, a.At) })
	if len(p.Events) > 12 {
		p.Events = p.Events[:12]
	}
}

func (p devicePath) fresh(at int64) bool {
	return p.At > 0 && at >= p.At && at-p.At < pathTTL
}
func (p devicePath) display(at int64) devicePath {
	events := slices.Clone(p.Events)
	if !p.fresh(at) {
		return devicePath{Events: events}
	}
	p.Events = events
	return p
}

func (n *Node) recordReport(id string, r xlink.Report) {
	p := n.pathFor(id)
	if r.Switch != nil {
		p.add(*r.Switch)
	}
	// Нулевой путь читает TUN. Не смешиваем с ним холостые замеры
	// дополнительных соединений и не теряем их события.
	if r.Connection != 0 {
		return
	}
	at := time.Now()
	entry := netip.AddrPortFrom(netip.AddrFrom4([4]byte(be.AppendUint32(nil, r.EntryIP))), uint16(r.Port))
	if entry != p.Entry || p.Transport != r.Transport || p.Exit != n.id {
		p.detector = xlink.Detector{}
	}
	p.Sample = xlink.Sample{Rate: r.Rate, RTT: r.RTT, Loss: r.Loss}
	p.Entry, p.Transport, p.At, p.Exit = entry, r.Transport, at.Unix(), n.id
	p.Reason = ""
	if r.Switch != nil && r.Switch.Valid() {
		p.Reason = r.Switch.Reason
	}
	p.Class, p.Confidence = r.Class, r.Confidence
	// Клиенты прежних версий посылали 80% после одного пика. Для
	// перегрузки требуем серию отчётов этого устройства и на принимающей стороне.
	class, confidence, _ := p.detector.PushAt(at, p.Sample, r.Capacity, xlink.Capacity{})
	if p.Class == xlink.Congestion {
		if class != p.Class {
			p.Class, p.Confidence = 0, 0
		} else {
			p.Confidence = min(confidence, p.Confidence)
		}
	}
	m := n.stats[n.id]
	m.Measured = p.At
	m.ClientClasses = r.Classes
	m.Rate, m.RTT, m.Loss = int(r.Rate), int(r.RTT), int(r.Loss)
	m.Slow, m.Confidence = int(p.Class), int(p.Confidence)
	n.stats[n.id] = m
}

// Для старых панелей очищаем поля последнего отчёта, включая доверие,
// при закрытии последней сессии и по давности самого замера.
func (m Metrics) fresh(at int64) Metrics {
	if m.Connections == 0 || m.Measured > at || at-m.Measured >= pathTTL {
		m.Measured, m.Rate, m.RTT, m.Loss, m.Slow, m.Confidence = 0, 0, 0, 0, 0, 0
	}
	return m
}

type pathUpdate struct {
	ID   string
	Path devicePath
}

// heartbeat ограничен 8000 байтами. Сначала свежие события, затем
// измерения. Передаём копии, сериализация идёт без блокировки ноды.
func (n *Node) addPaths(req *heartbeat) {
	at := now()
	var ids []string
	for id, p := range n.paths {
		if p.Exit == n.id && p.fresh(at) {
			ids = append(ids, id)
		}
	}
	// Не вытесняем устройства без событий при заполненном heartbeat.
	slices.SortFunc(ids, func(a, b string) int {
		x, y := n.paths[a], n.paths[b]
		if x.pending() != y.pending() {
			if x.pending() {
				return -1
			}
			return 1
		}
		return cmp.Compare(x.sent, y.sent)
	})
	for _, id := range ids[:min(24, len(ids))] {
		v := n.paths[id].devicePath
		v.Events = slices.Clone(v.Events[:min(2, len(v.Events))])
		req.Paths = append(req.Paths, pathUpdate{id, v})
	}
}

func (p *telemetry) pending() bool {
	return len(p.Events) > 0 && p.Events[0].At != p.reported
}

func (n *Node) sentPaths(paths []pathUpdate) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, u := range paths {
		p := n.paths[u.ID]
		if p == nil {
			continue
		}
		p.sent = now()
		if len(u.Path.Events) > 0 {
			p.reported = u.Path.Events[0].At
		}
	}
}

func (n *Node) receivePath(s *Network, member string, update pathUpdate) {
	i, ok := s.index.devices[update.ID]
	v := update.Path
	if v.Reason != "" && v.Reason.Text() == "" {
		return
	}
	if !ok || !s.activeDevice(i, member) || s.token(s.Devices[i].Token).Rights&provider.Link == 0 || v.Exit != member || !v.fresh(now()) ||
		v.Class > xlink.Endpoint || v.Confidence > 100 || v.Sample.Loss > 1000 || v.Transport > 2 || !v.Entry.Addr().Is4() {
		return
	}
	p := n.pathFor(update.ID)
	for _, event := range v.Events {
		p.add(event)
	}
	if v.At > p.At {
		v.Events = p.Events
		p.devicePath = v
	}
}
