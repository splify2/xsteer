package qos

import "runtime"

// При непрерывной готовности TUN или потока цикл может занять весь
// квант Go. На границах серий даём запуститься и отправителю DATAGRAM.
// При пустой очереди готовых горутин явного ожидания нет.
type Burst uint8

func (b *Burst) Yield() {
	*b++
	if *b%16 == 0 {
		runtime.Gosched()
	}
}
