package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"github.com/splify2/xsteer/conf"
	"github.com/splify2/xsteer/service"
)

var UpdateKey string
var Build = "0"

func cmdUpdate(args []string) error {
	if UpdateKey == "" {
		return errors.New("в сборке отсутствует ключ обновлений")
	}
	current, e := strconv.ParseUint(Build, 10, 64)
	if e != nil || current == 0 {
		return errors.New("не задан номер установленной сборки")
	}
	windows := runtime.GOOS == "windows"
	if windows && len(args) != 1 || !windows && (len(args) != 2 || !filepath.IsAbs(args[1])) {
		return errors.New("update ПРОФИЛЬ [абсолютный путь к локальному установщику вне Windows]")
	}
	c, k, _, e := conf.LoadAny(args[0], conf.RoleSpoke)
	if e != nil {
		return e
	}
	defer k.Wipe()
	src, e := service.Sources(c, k, false)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	r, e := service.Latest(ctx, src, runtime.GOOS+"-"+runtime.GOARCH, UpdateKey, current)
	if e != nil {
		return e
	}
	dir, e := os.MkdirTemp("", "xsteer-update-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "package")
	if windows {
		path += ".exe"
	}
	if e = service.Fetch(ctx, src, fmt.Sprintf("%x", r.ID), path, service.Options{}); e != nil {
		return e
	}
	var cmd *exec.Cmd
	if windows {
		cmd = exec.Command(path)
	} else {
		cmd = exec.Command(args[1], path)
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}
