package xlink

import (
	"encoding/json"
	"os"
	"slices"
	"testing"
)

type interval struct {
	Until                  int
	A, B, C                Sample
	Pin                    int
	Fast, Foreign, Shuffle bool
}
type scenario struct {
	Name     string
	Segments []interval
	Want     []string
}

var bandwidth = [...]uint32{40000, 120000, 240000}

func (v interval) input(t int) ([3]Sample, uint32) {
	s := [3]Sample{v.A, v.B, v.C}
	for i, rtt := range []uint32{30000, 80000, 150000} {
		if s[i].RTT == 0 {
			s[i].RTT = rtt
		}
	}
	if v.Shuffle {
		s[0].RTT = uint32(28000 + t%18*1000)
		if t%120 == 0 {
			s[0].RTT = 101000
		}
	}
	var busy uint32
	if v.Foreign && t%34 < 28 {
		busy = 38000
		s[0].RTT = 108000
	}
	return s, busy
}

func TestSteeringBench(t *testing.T) {
	raw, e := os.ReadFile("testdata/routing.json")
	if e != nil {
		t.Fatal(e)
	}
	var cases []scenario
	if e = json.Unmarshal(raw, &cases); e != nil {
		t.Fatal(e)
	}
	for _, tc := range cases {
		var d Detector
		var rtts []uint32
		current, switches, worse, probe := 0, 0, 0, 0
		var shelf uint32
		var slow, impaired int
		for sec := 0; sec < 1800; sec += 2 {
			v := tc.Segments[0]
			for _, j := range tc.Segments {
				if sec < j.Until {
					v = j
					break
				}
			}
			s, busy := v.input(sec)
			local := Capacity{CPU: 500000, Limit: 500000}
			remote := Capacity{CPU: 500000, Limit: bandwidth[current]}
			if current == 0 {
				remote.Busy = busy
			}
			r := s[current]
			next := current
			class, _, _ := d.Push(r, local, remote)
			back := current != 0 && class != Plateau
			if v.Pin > 0 {
				next = v.Pin
			} else if (back || d.Candidate) && sec >= probe {
				probe = sec + 120
				var paths []Path
				for i := range s {
					if i != current && (!back || i == 0) {
						paths = append(paths, Path{Key: [32]byte{byte(i)}})
					}
				}
				p, _, ok := Choose(Path{Key: [32]byte{byte(current)}}, paths, Quality{r.Rate, r.RTT}, class == Plateau, back, shelf, func(p Path) (Quality, error) { i := p.Key[0]; return Quality{bandwidth[i], s[i].RTT}, nil })
				if ok {
					next = int(p.Key[0])
					if !back {
						shelf = r.Rate
					}
				}
			}
			if current != next {
				switches++
				current = next
				d = Detector{}
			}
			if current == 2 {
				slow += 2
			}
			if s[current].RTT >= 180000 || s[current].Loss >= 20 {
				impaired += 2
			}
			rtts = append(rtts, s[current].RTT)
			if s[current].RTT > min(s[0].RTT, s[1].RTT, s[2].RTT) {
				worse += 2
			}
		}
		slices.Sort(rtts)
		t.Log(tc.Name, switches, worse, slow, impaired, rtts[(len(rtts)*95-1)/100])
	}
}
