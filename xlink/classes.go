package xlink

import "github.com/splify2/xsteer/internal/qos"

// Только для согласованного расширения xtun. Отчёт не содержит ключей потоков.
func (r Report) EncodeClasses() []byte {
	b := r.Encode()
	s := r.Classes
	b = be.AppendUint32(b, uint32(s.Normal))
	b = be.AppendUint32(b, uint32(s.Fast))
	b = be.AppendUint32(b, uint32(s.Bulk))
	for _, v := range []uint64{s.Before, s.After, s.Recovered, s.QueueUS} {
		b = be.AppendUint64(b, v)
	}
	return b
}
func DecodeClasses(b []byte) (Report, bool) {
	if len(b) != ReportSize+44 {
		return Report{}, false
	}
	r, ok := Decode(b[:ReportSize])
	b = b[ReportSize:]
	s := qos.Stats{Normal: int(be.Uint32(b)), Fast: int(be.Uint32(b[4:])), Bulk: int(be.Uint32(b[8:])), Before: be.Uint64(b[12:]), After: be.Uint64(b[20:]), Recovered: be.Uint64(b[28:]), QueueUS: be.Uint64(b[36:])}
	r.Classes = s
	return r, ok && uint(s.Fast) <= 16384 && uint(s.Normal) <= 16384 && uint(s.Bulk) <= 16384 && s.Before >= s.After && s.Before-s.After == s.Recovered
}
