package main

import (
	"context"
	"fmt"
	"image"
	"time"

	"github.com/lxn/walk"
	"github.com/splify2/xsteer/internal/desktop"
	"github.com/splify2/xsteer/xlink"
)

type flagCache struct {
	sheets  map[int]*image.NRGBA
	bitmaps map[string]*walk.Bitmap
}

func (f *flagCache) bitmap(code string, width int) *walk.Bitmap {
	size := 16
	if width > 16 {
		size = 24
	}
	if width > 24 {
		size = 32
	}
	rect := flagRect(code, size)
	if rect.Empty() {
		return nil
	}
	if f.sheets == nil {
		f.sheets = map[int]*image.NRGBA{}
		f.bitmaps = map[string]*walk.Bitmap{}
	}
	id := fmt.Sprint(code, size)
	if f.bitmaps[id] == nil {
		if f.sheets[size] == nil {
			sheet, err := readSheet(size)
			if err != nil {
				return nil
			}
			f.sheets[size] = sheet
		}
		bmp, err := walk.NewBitmapFromImage(f.sheets[size].SubImage(rect))
		if err != nil {
			return nil
		}
		f.bitmaps[id] = bmp
	}
	return f.bitmaps[id]
}

func (f *flagCache) dispose() {
	for _, bmp := range f.bitmaps {
		bmp.Dispose()
	}
}

type serverList struct {
	flags flagCache
	rows  []desktop.ServerRow
	box   *walk.ListBox
}

func (l *serverList) ItemHeightDependsOnWidth() bool { return true }
func (l *serverList) DefaultItemHeight() int         { return l.box.IntFrom96DPI(28) }
func (l *serverList) ItemHeight(index, width int) int {
	if index >= 0 && index < len(l.rows) && l.rows[index].Group != "" {
		return l.box.IntFrom96DPI(50)
	}
	return l.DefaultItemHeight()
}

const lineFormat = walk.TextSingleLine | walk.TextNoPrefix | walk.TextVCenter | walk.TextEndEllipsis

func (l *serverList) StyleItem(s *walk.ListItemStyle) {
	i := s.Index()
	if i < 0 || i >= len(l.rows) {
		return
	}
	row := l.rows[i]
	px := l.box.IntFrom96DPI
	b := s.BoundsPixels()
	b.X += px(9)
	b.Width -= px(18)
	if row.Group != "" {
		header := b
		header.Height = px(22)
		s.DrawText(row.Group, header, lineFormat)
		b.Y += header.Height
		b.Height -= header.Height
	}
	if row.Index >= 0 {
		size := px(16)
		if bmp := l.flags.bitmap(row.Country, size); bmp != nil {
			s.Canvas().DrawImageStretchedPixels(bmp, walk.Rectangle{X: b.X, Y: b.Y + (b.Height-size)/2, Width: size, Height: size})
		}
		b.X += px(24)
		b.Width -= px(24)
		delay := "—"
		if row.RTT > 0 {
			delay = fmt.Sprintf("%d мс", max(int64(1), row.RTT.Milliseconds()))
		}
		s.DrawText(delay, b, lineFormat|walk.TextRight)
		b.Width -= px(92)
	}
	s.DrawText(row.Name, b, lineFormat)
}

func (a *app) showServers(p desktop.Profile, d xlink.Directory) {
	rtt := map[string]time.Duration{}
	for ep, v := range a.latencies {
		rtt[ep] = v
	}
	for _, v := range a.report.Results {
		if v.Service == "xtun" && v.RTTms > 0 && rtt[v.Node] == 0 {
			rtt[v.Node] = time.Duration(v.RTTms * float64(time.Millisecond))
		}
	}
	a.servers.rows = p.Servers(d, rtt)
	var labels []string
	selected := 0
	for i, r := range a.servers.rows {
		labels = append(labels, r.Name)
		if !p.AutoNode && r.Index == p.Selected {
			selected = i
		}
	}
	a.servers.box.SetModel(labels)
	a.servers.box.SetCurrentIndex(selected)
	a.servers.box.EnsureItemVisible(selected)
	a.nodeMenu(labels, selected)
}

func (a *app) measureServers() {
	p, ok := a.selected()
	if !ok || !a.offline() {
		return
	}
	a.job("Измеряем задержку…", func(ctx context.Context) (func(), error) {
		rtt := p.Latencies(ctx)
		return func() {
			a.latencies = rtt
			a.refresh()
			if len(rtt) == 0 {
				a.activity.SetText("Нет ответов xlink. Проверьте доступ и соединение.")
			}
		}, nil
	})
}

func (a *app) drawServer(canvas *walk.Canvas, _ walk.Rectangle) error {
	st := a.state
	if !st.Connected || !a.online {
		return nil
	}
	name := st.DisplayName
	if name == "" {
		name = st.Endpoint
	}
	b := a.serverTitle.ClientBoundsPixels()
	size := a.serverTitle.IntFrom96DPI(24)
	if bmp := a.servers.flags.bitmap(st.Country, size); bmp != nil {
		canvas.DrawImageStretchedPixels(bmp, walk.Rectangle{X: b.X, Y: b.Y + (b.Height-size)/2, Width: size, Height: size})
		b.X += size + 8
		b.Width -= size + 8
	}
	return canvas.DrawTextPixels(name, a.title.Font(), a.title.TextColor(), b, lineFormat)
}
