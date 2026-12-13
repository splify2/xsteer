package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/splify2/xsteer/internal/desktop"
	"github.com/splify2/xsteer/service"
)

func (a *app) download(p desktop.Profile, src string) error {
	if !service.External(src) {
		if _, err := desktop.ObjectID(strings.TrimPrefix(src, "xdown://")); err != nil {
			return err
		}
	}
	for _, d := range a.view.Downloads {
		if d.State == "run" {
			return errBusy
		}
	}
	path, err := a.file("Сохранить в новый файл или продолжить загрузку", "Все файлы|*.*", true)
	if err != nil || path == "" {
		return err
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return errors.New("выберите новое имя файла")
	}
	d := download{Name: filepath.Base(path), State: "run"}
	a.view.Downloads = append([]download{d}, a.view.Downloads[:min(len(a.view.Downloads), 49)]...)
	go func() {
		var measured uint32
		var last time.Time
		var prev int64
		err := p.Down(a.ctx, src, path, service.Options{
			Measured: func(v uint32) { measured = v },
			Streams:  func(n int) { d.Streams = n },
			Progress: func(done, total int64) {
				now := time.Now()
				if now.Sub(last) < 200*time.Millisecond && done != total {
					return
				}
				if !last.IsZero() && now.After(last) {
					d.Speed = float64(done-prev) * 8 / now.Sub(last).Seconds()
				}
				prev, last = done, now
				d.Size, d.Done = total, float64(done)/float64(max(1, total))
				cur := d
				a.post(func() { a.view.Downloads[0] = cur })
			},
		})
		a.post(func() {
			d.Streams, d.Speed = 0, 0
			if err != nil {
				d.State, d.Note = "fail", err.Error()
			} else {
				d.State, d.Note, d.Done = "done", "проверено", 1
				if current, ok := a.selected(); ok && measured > 0 {
					current.History = current.History.Record(time.Now(), measured)
					if e := a.replace(current); e != nil {
						a.problem = e
					}
				}
			}
			a.view.Downloads[0] = d
		})
	}()
	return nil
}

type availableUpdate struct {
	manifest []byte
	pkg      desktop.Package
	current  uint64
}

func latest(ctx context.Context, p desktop.Profile) (*availableUpdate, error) {
	current, err := strconv.ParseUint(Build, 10, 64)
	if err != nil {
		return nil, err
	}
	cfg, sec, err := p.Open()
	if err != nil {
		return nil, err
	}
	defer sec.Wipe()
	src, err := service.Sources(cfg, sec, false)
	if err != nil {
		return nil, err
	}
	release, err := service.Latest(ctx, src, "windows-"+runtime.GOARCH, UpdateKey, current)
	if err != nil {
		return nil, err
	}
	m, err := desktop.ParsePackage(release.Raw, UpdateKey, current)
	if err != nil {
		return nil, err
	}
	return &availableUpdate{release.Raw, m, current}, nil
}

func (a *app) checkUpdate(p desktop.Profile, auto bool) error {
	if UpdateKey == "" {
		return errors.New("в сборке отсутствует ключ издателя")
	}
	if a.view.Updating != "" {
		return errBusy
	}
	a.view.Updating = "Проверяем обновления…"
	go func() {
		u, err := latest(a.ctx, p)
		if auto && err == nil {
			_, err = u.fetch(a.ctx, p)
		}
		a.post(func() {
			a.view.Updating = ""
			if errors.Is(err, service.ErrVersion) {
				a.update, a.view.Update = nil, nil
				if !auto {
					a.view.UpdateNote = "Установлена актуальная версия"
				}
			} else if err != nil {
				if !auto {
					a.problem = err
				}
			} else {
				ver := strconv.FormatUint(u.pkg.Build, 10)
				a.update, a.view.Update = u, &ver
				a.view.UpdateNote = ""
			}
		})
	}()
	return nil
}

func (u *availableUpdate) fetch(ctx context.Context, p desktop.Profile) (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return p.FetchUpdate(ctx, u.manifest, UpdateKey, u.current, filepath.Join(dir, "xsteer", "updates"), true)
}

func (a *app) installUpdate(p desktop.Profile) error {
	u := a.update
	if u == nil || a.view.Updating != "" {
		return errAction
	}
	a.view.Updating = "Загружаем и проверяем установщик…"
	go func() {
		path, err := u.fetch(a.ctx, p)
		a.post(func() {
			a.view.Updating = ""
			if err != nil {
				a.problem = err
				return
			}
			if a.status.Active || a.connecting != nil || a.submitting {
				a.problem = errActive
				return
			}
			if a.confirm(fmt.Sprintf("Подпись проверена. Закрыть xsteer и установить сборку %d?", u.pkg.Build)) {
				a.problem = a.install(path, u.pkg)
			}
		})
	}()
	return nil
}
