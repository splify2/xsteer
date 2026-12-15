// Параллельные пробы в изолированных пространствах tests/xtun/netem.sh.
package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/splify2/xsteer/tests/xtun/latency"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	if os.Args[1] == "verify" {
		var state struct {
			Conns   int
			Classes struct{ Fast int }
		}
		b, err := os.ReadFile(os.Args[2])
		check(err)
		check(json.Unmarshal(b, &state))
		n, err := strconv.Atoi(os.Args[3])
		check(err)
		if state.Conns != n || state.Classes.Fast != 2 {
			panic(fmt.Sprintf("ожидались %d путей, ICMP и UDP в Fast, получено %+v", n, state))
		}
		return
	}
	addr := fmt.Sprintf("10.79.0.1:%d", latency.Port)
	var b [2048]byte
	if os.Args[1] == "server" {
		c, err := net.ListenPacket("udp4", addr)
		check(err)
		for {
			n, a, err := c.ReadFrom(b[:])
			check(err)
			if n == 100 {
				_, err = c.WriteTo(b[:n], a)
				check(err)
			}
		}
	}
	d, err := time.ParseDuration(os.Args[1])
	check(err)
	udp, err := net.Dial("udp4", addr)
	check(err)
	ping, err := net.Dial("ip4:icmp", "10.79.0.1")
	check(err)
	var game, echo latency.Probe
	read := func(c net.Conn, p *latency.Probe) {
		var buf [2048]byte
		for {
			n, _, err := c.(net.PacketConn).ReadFrom(buf[:])
			check(err)
			p.Reply(buf[:n])
		}
	}
	go read(udp, &game)
	go read(ping, &echo)
	stop := make(chan struct{})
	go latency.Run(stop, func() {
		_, err := udp.Write(game.Send(false))
		check(err)
		_, err = ping.Write(echo.Send(true))
		check(err)
	})
	time.Sleep(d)
	close(stop)
	end := time.Now()
	time.Sleep(500 * time.Millisecond)
	game.Report("udp", time.Time{}, end)
	echo.Report("icmp", time.Time{}, end)
}
