package main

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/splify2/xsteer/bootstrap"
	"github.com/splify2/xsteer/invite"
	"github.com/splify2/xsteer/service"
)

func cmdBootstrap(args []string) error {
	if len(args) != 1 {
		return errors.New("bootstrap НОВЫЙ_ФАЙЛ, ссылка со стандартного ввода")
	}
	if _, err := os.Lstat(args[0]); !errors.Is(err, os.ErrNotExist) {
		return errors.New("нужен новый файл профиля")
	}
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, int64(invite.MaxLength+3)))
	if e != nil || len(raw) >= invite.MaxLength+3 {
		return errors.New("ошибка чтения ссылки")
	}
	b, err := bootstrap.Import(context.Background(), strings.TrimSpace(string(raw)), os.Getenv("XSTEER_PIN"), nil)
	if err != nil && !errors.Is(err, service.Pending) {
		return err
	}
	if e = exclusive(args[0], b); e != nil {
		return e
	}
	return err
}
