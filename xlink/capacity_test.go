package xlink

import (
	"testing"
	"time"
)

func TestCapacityExcludesWarmup(t *testing.T) {
	// Произвольный RTT и разгон, затем 1 Гбит/с.
	for _, n := range []int{2, 11, capacityBlocks} {
		arrived := make([]time.Duration, n)
		for i := n/2 - 1; i < n; i++ {
			arrived[i] = 500*time.Millisecond + time.Duration((i-n/2+1)*blockSize*8)*time.Nanosecond
		}
		if v := capacityRate(arrived); v != 1000000 {
			t.Fatal(n, v)
		}
	}
}
