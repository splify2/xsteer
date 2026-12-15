package qos

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"
)

// Эти же векторы можно передать xq_observe. Контрольные суммы нулевые,
// байты после префикса до IPv4 total length заполнены нулями.
func TestXlosslessVectors(t *testing.T) {
	var vectors []struct {
		Name  string
		Rules []string
		Queue *queueVector
		Steps []struct {
			MS, Count, Interval int64
			IPv4, Packet, Flow  string
			Seq                 uint32
		}
	}
	raw, err := os.ReadFile("testdata/xlossless.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &vectors); err != nil || len(vectors) == 0 {
		t.Fatal(err)
	}
	for _, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			if v.Queue != nil {
				v.Queue.check(t)
			}
			var table Table
			var rules []Rule
			for _, s := range v.Rules {
				r, ok := ParseRule(s)
				if !ok {
					t.Fatal(s)
				}
				rules = append(rules, r)
			}
			for i, s := range v.Steps {
				prefix, err := hex.DecodeString(s.IPv4)
				if err != nil || len(prefix) < 4 {
					t.Fatal(i, err)
				}
				b := make([]byte, binary.BigEndian.Uint16(prefix[2:]))
				if copy(b, prefix) != len(prefix) {
					t.Fatal(i, "длина")
				}
				for j := range max(1, s.Count) {
					now := time.UnixMilli(s.MS + j*s.Interval)
					d := table.Observe(0, b, now, rules, true)
					stats := table.Snapshot(now, &Counters{})
					if got := [...]string{"normal", "xlossless", "bulk"}[d.Class]; got != s.Packet || s.Seq != d.Seq ||
						stats.Normal+stats.Fast+stats.Bulk != 1 || map[string]int{"normal": stats.Normal, "bulk": stats.Bulk, "xlossless": stats.Fast}[s.Flow] != 1 {
						t.Fatalf("шаг %d, повтор %d, пакет %s, seq %d, таблица %+v", i, j, got, d.Seq, stats)
					}
				}
			}
		})
	}
}

func TestCadenceBoundaries(t *testing.T) {
	for _, period := range []int64{6, 7, 8, 50, 51, 52} {
		var table Table
		var now time.Time
		for i := range int64(16) {
			now = time.UnixMilli(i * period)
			for _, rev := range []bool{false, true} {
				table.Observe(0, packet(300, 17, rev), now, nil, false)
			}
		}
		if (table.Snapshot(now, &Counters{}).Fast == 1) != (period >= 7 && period <= 51) {
			t.Fatal(period)
		}
	}
}

func TestPureACK(t *testing.T) {
	for _, test := range []struct {
		size           int
		ihl, th, flags byte
		ack            bool
	}{{40, 5, 5, 16, true}, {52, 5, 8, 16, true}, {56, 6, 8, 0xd0, true}, {52, 5, 8, 18, false}, {53, 5, 8, 16, false}, {40, 5, 0, 16, false}, {52, 15, 8, 16, false}} {
		b := packet(test.size, 6, false)
		b[0] = 64 + test.ihl
		if off := 4 * test.ihl; int(off)+13 < len(b) {
			b[off+12], b[off+13] = test.th<<4, test.flags
		}
		if PureACK(b) != test.ack {
			t.Error(test)
		}
	}
}
