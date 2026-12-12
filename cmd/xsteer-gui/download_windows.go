package main

import (
	"context"

	"github.com/lxn/walk"
	d "github.com/lxn/walk/declarative"
	"github.com/splify2/xsteer/internal/desktop"
)

func (a *app) downloadsPage() d.TabPage {
	return page("Загрузки", head("Скачать файл через xdown"),
		d.TextLabel{MinSize: d.Size{Width: 420}, Text: "Вставьте SHA-256 от отправителя. Если загрузку прервали, выберите тот же путь, чтобы продолжить."},
		d.LineEdit{AssignTo: &a.downloadID, Accessibility: accessible("SHA-256 файла"), MaxLength: 64, CueBanner: "SHA-256 файла"},
		row(button("Скачать файл…", a.download), d.HSpacer{}), d.VSpacer{})
}

func (a *app) download() {
	p, ok := a.selected()
	if !ok {
		return
	}
	id, e := desktop.ObjectID(a.downloadID.Text())
	if e != nil {
		a.warn(e)
		return
	}
	dlg := walk.FileDialog{Title: "Сохранить файл", Filter: "Все файлы|*.*"}
	ok, e = dlg.ShowSave(a.mw)
	if e != nil {
		a.warn(e)
		return
	}
	if !ok {
		return
	}
	a.job("Скачиваем и проверяем файл…", func(ctx context.Context) (func(), error) {
		return func() { a.activity.SetText("Файл сохранён. SHA-256 совпал.") }, p.Download(ctx, id, dlg.FilePath)
	})
}
