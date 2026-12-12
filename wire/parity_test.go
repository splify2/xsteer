package wire

import (
	"encoding/binary"
	"testing"
)

func TestEvictedReplay(t *testing.T) {
	var w Window
	ahead := uint32(WinRing + 10)
	w.Commit(ahead)
	for i := 1; i < WinRing; i++ {
		w.Commit(uint32(i))
	}
	w.Commit(ahead + 1)
	if w.Check(ahead) {
		t.Error("после вытеснения вновь принят прежний номер")
	}
}
func TestRecordCeiling(t *testing.T) {
	r := make([]byte, RecHdr+MaxRecord+1)
	RecBuild(r, Tag)
	binary.BigEndian.PutUint16(r[3:], MaxRecord+1)
	if _, e := RecParse(r); e == nil {
		t.Error("слишком длинная запись")
	}
}
func TestBatchLimits(t *testing.T) {
	out := make([]byte, MaxRecord)
	frames := make([][]byte, BatchFramesMax+1)
	for i := range frames {
		frames[i] = []byte{1}
	}
	if BatchBuild(out, frames) != 0 {
		t.Error("слишком много кадров")
	}
	if BatchBuild(out, [][]byte{{1}, nil}) != 0 {
		t.Error("пустой кадр")
	}
	if BatchIter([]byte{CtlBatch}, nil) {
		t.Error("пустой контейнер")
	}
	out[0] = CtlBatch
	binary.BigEndian.PutUint16(out[1:], MaxRecord-3)
	if BatchIter(out, func([]byte) {}) {
		t.Error("пачка длиннее записи")
	}
}
func TestEverySplit(t *testing.T) {
	b := make([]byte, RecHdr+Tag+3)
	RecBuild(b, Tag+3)
	for i := 1; i < len(b); i++ {
		var r Reasm
		seen := 0
		fn := func(body, hdr []byte, rel uint32) {
			seen++
			if rel != 1 || len(body) != Tag+3 || len(hdr) != RecHdr {
				t.Fatal(i, rel)
			}
		}
		r.FeedAll(2, 1, b[:i], fn)
		r.FeedAll(2+uint32(i), 1, b[i:], fn)
		if seen != 1 {
			t.Errorf("потеря на смещении %d", i)
		}
	}
}
func FuzzFrame(f *testing.F) {
	f.Add([]byte{1, 1, 1, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		fr, p, e := ParseFrame(b, 1)
		if e == nil {
			if len(p)+ChannelHeader != len(b) {
				t.Fatal("размер")
			}
			var check [ChannelHeader]byte
			fr.Put(check[:])
			if check != [ChannelHeader]byte(b) {
				t.Fatal("заголовок")
			}
		}
	})
}
