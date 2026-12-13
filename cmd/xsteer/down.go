package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/service"
)

func cmdDown(args []string) error {
	if len(args) == 0 {
		return errors.New("down URL|SHA256 [-o файл] [-j потоки] [-c профиль] [-auth]")
	}
	target := args[0]
	profile := os.Getenv("XSTEER_CONFIG")
	if profile == "" {
		profile = "xsteer.conf"
	}
	out := strings.TrimPrefix(target, "xdown://")
	if service.External(target) {
		out = "download"
	}
	var opt service.Options
	flags := flag.NewFlagSet("down", flag.ContinueOnError)
	flags.BoolVar(&opt.Authenticated, "auth", false, "использовать сертификат устройства и пути xlink для публикации")
	flags.IntVar(&opt.Jobs, "j", 0, "1–16 потоков, 0 — автоматически")
	flags.StringVar(&profile, "c", profile, "профиль xsteer 2")
	flags.StringVar(&out, "o", out, "файл назначения")
	if e := flags.Parse(args[1:]); e != nil {
		return e
	}
	if flags.NArg() != 0 || strings.ContainsAny(out, "\x00\r\n") {
		return errors.New("проверьте параметры down")
	}
	c, k, _, e := conf.LoadAny(profile, conf.RoleSpoke)
	if e != nil {
		return e
	}
	defer k.Wipe()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	last := int64(-1)
	start := time.Now()
	opt.Measured = receiveHistory(c)
	opt.Progress = func(n, total int64) {
		if last < 0 {
			last = n
			start = time.Now()
		}
		if dt := time.Since(start); dt > 250*time.Millisecond || n == total {
			fmt.Fprintf(os.Stderr, "\r%d / %d байт   %.1f Мбит/с    ", n, total, 8*float64(n-last)/max(1, dt.Seconds()*1e6))
			start, last = time.Now(), n
		}
	}
	defer fmt.Fprintln(os.Stderr)
	return service.Down(ctx, c, k, target, out, opt)
}
