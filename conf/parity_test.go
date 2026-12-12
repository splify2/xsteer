package conf

import (
	"strings"
	"sync"
	"testing"
)

func TestConcurrentWipe(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				s := Secrets{HasPriv: true}
				s.Wipe()
			}
		}()
	}
	wg.Wait()
}
func TestLineBoundaries(t *testing.T) {
	k := KeyEncode([32]byte{1})
	file := "[Interface]\nPrivateKey = " + k + "\nAddress = 10.77.0.2/24\nSNI = a\x00b\n[Peer]\nPublicKey = " + k + "\nEndpoint = 127.0.0.1:1234\nAllowedIPs = 0.0.0.0/0\n"
	if _, _, e := Parse([]byte(file), RoleSpoke); e == nil {
		t.Error("принят NUL")
	}
	key := KeyEncodeURL([32]byte{1})
	link := "xs://" + key + "@127.0.0.1:1234?pk=" + key + "&ip=10.77.0.2/24&allowed=0.0.0.0/0&sni=a%0AMTU%20%3D%201200"
	if _, _, _, e := ParseLink(link, RoleSpoke); e == nil {
		t.Error("значение параметра перешло на следующую строку")
	}
	if _, _, _, e := ParseLink("xs://"+key+"@%ZZ:1234", RoleSpoke); e == nil || strings.Contains(e.Error(), key) {
		t.Error("текст ошибки содержит приватный ключ")
	}
}
