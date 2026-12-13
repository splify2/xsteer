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

	"github.com/lxn/walk"
	d "github.com/lxn/walk/declarative"
	"github.com/splify2/xsteer/internal/desktop"
	"github.com/splify2/xsteer/service"
)

func (a *app) downloadsPage() d.TabPage {
	return page("Загрузки", head("Скачать файл через xdown"),
		d.TextLabel{MinSize: d.Size{Width: 420}, Text: "Вставьте ссылку или SHA-256 от отправителя. Чтобы продолжить загрузку после перезапуска, выберите тот же путь."},
		d.LineEdit{AssignTo: &a.source, Accessibility: accessible("Ссылка или SHA-256 файла"), CueBanner: "Ссылка HTTP(S), xdown:// или SHA-256", MaxLength: 4096},
		row(button("Скачать", func() { a.download(false) }), button("Продолжить", func() { a.download(true) }), d.HSpacer{}),
		d.ProgressBar{AssignTo: &a.bar, MaxValue: 100},
		d.Label{AssignTo: &a.speed, Text: "При паузе проверенные части сохраняются рядом с файлом."}, d.VSpacer{})
}
func (a *app) download(resume bool) {
	if !a.applyReceive() {
		return
	}
	p, ok := a.selected()
	if !ok || !a.modern {
		a.warn(errors.New("выберите профиль xsteer 2"))
		return
	}
	src := strings.TrimSpace(a.source.Text())
	if a.cancel != nil || src == "" {
		return
	}
	if !service.External(src) {
		if _, e := desktop.ObjectID(strings.TrimPrefix(src, "xdown://")); e != nil {
			a.warn(e)
			return
		}
	}
	if !resume || a.downSrc != src || a.downFile == "" {
		dialog := walk.FileDialog{Title: "Сохранить в новый файл", FilePath: "download", Filter: "Все файлы|*.*"}
		yes, e := dialog.ShowSave(a.mw)
		if e != nil {
			a.warn(e)
		}
		if !yes {
			return
		}
		a.downSrc, a.downFile = src, dialog.FilePath
	}
	path := a.downFile
	a.bar.SetValue(0)
	a.stopJob.SetText("Пауза")
	a.job("Загрузка через xdown…", func(ctx context.Context) (func(), error) {
		var at time.Time
		var prev int64
		var measured uint32
		e := p.Down(ctx, src, path, service.Options{Measured: func(v uint32) { measured = v }, Progress: func(done, total int64) {
			dt := time.Since(at)
			if dt < 200*time.Millisecond && done != total {
				return
			}
			speed := float64(done-prev) / max(1, dt.Seconds()*1e6)
			at, prev = time.Now(), done
			a.mw.Synchronize(func() {
				a.bar.SetValue(int(100 * done / max(1, total)))
				a.speed.SetText(fmt.Sprintf("%.2f из %.2f МБ   ·   %.2f МБ/с", float64(done)/1e6, float64(total)/1e6, speed))
			})
		}})
		return func() {
			if measured > 0 {
				if current, ok := a.selected(); ok {
					current.History = current.History.Record(time.Now(), measured)
					a.replace(current)
				}
			}
			a.downFile = ""
			a.bar.SetValue(100)
			a.speed.SetText("Сохранено в " + path)
		}, e
	})
}
func (a *app) checkUpdates(auto bool) {
	if UpdateKey == "" {
		if !auto {
			a.warn(errors.New(updateNotice()))
		}
		return
	}
	p, ok := a.selected()
	if !ok || !a.modern {
		if !auto {
			a.warn(errors.New("для xdown нужен профиль провайдера"))
		}
		return
	}
	current, e := strconv.ParseUint(Build, 10, 64)
	if e != nil {
		a.warn(e)
		return
	}
	a.job("Проверка обновлений через xdown…", func(ctx context.Context) (func(), error) {
		c, k, e := p.Open()
		if e != nil {
			return nil, e
		}
		defer k.Wipe()
		src, e := service.Sources(c, k, false)
		if e != nil {
			return nil, e
		}
		release, e := service.Latest(ctx, src, "windows-"+runtime.GOARCH, UpdateKey, current)
		if errors.Is(e, service.ErrVersion) {
			return func() { a.activity.SetText("Установлена актуальная версия") }, nil
		}
		if auto && e != nil {
			return func() { a.activity.SetText("Не удалось проверить обновления") }, nil
		}
		if e != nil {
			return nil, e
		}
		m, e := desktop.ParsePackage(release.Raw, UpdateKey, current)
		if e != nil {
			return nil, e
		}
		dir, e := os.UserCacheDir()
		if e != nil {
			return nil, e
		}
		path, e := p.FetchUpdate(ctx, release.Raw, UpdateKey, current, filepath.Join(dir, "xsteer", "updates"), true)
		return func() { a.offerInstall(path, m) }, e
	})
}
