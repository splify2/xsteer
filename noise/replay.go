package noise

// Номера DATAGRAM плотные. Один запасной блок позволяет очищать новое
// слово целиком, не затрагивая левую границу окна даже при сдвиге на бит.
const datagramWindow = 8192

type replayWindow struct {
	top   uint64
	words [datagramWindow/64 + 1]uint64
}

func (w *replayWindow) check(n uint64) bool {
	return n != 0 && (n > w.top || w.top-n < datagramWindow &&
		w.words[(n/64)%uint64(len(w.words))]&(1<<(n%64)) == 0)
}

// Только после успешной аутентификации. Разность номеров блоков
// помещается в uint64 даже при последнем допустимом nonce.
func (w *replayWindow) commit(n uint64) {
	const blocks = uint64(len(w.words))
	if n > w.top {
		for i := min(n/64-w.top/64, blocks); i > 0; i-- {
			w.words[(n/64+1-i)%blocks] = 0
		}
		w.top = n
	}
	w.words[n/64%blocks] |= 1 << (n % 64)
}
