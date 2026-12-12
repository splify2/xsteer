// Генератор для конкретного Twemoji Country Flags 0.1.10. Не принимает
// пользовательские шрифты. На выходе три PNG с ячейками AA ... ZZ.
package main

import (
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"log"
	"os"

	"github.com/tdewolff/font"
	"golang.org/x/image/draw"
	"golang.org/x/image/font/sfnt"
	"golang.org/x/image/math/fixed"
	"golang.org/x/image/vector"
)

func u16(b []byte) int { return int(binary.BigEndian.Uint16(b)) }
func u32(b []byte) int { return int(binary.BigEndian.Uint32(b)) }
func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func table(ttf []byte, name string) []byte {
	for i := range u16(ttf[4:]) {
		r := ttf[12+i*16:]
		if string(r[:4]) == name {
			start := u32(r[8:])
			return ttf[start : start+u32(r[12:])]
		}
	}
	panic("нет таблицы " + name)
}

// GSUB этого шрифта имеет один lookup типа LigatureSubst и один
// непрерывный диапазон Coverage Format 2. Сопоставляем пару региональных
// символов с глифом флага до разбора цветных слоёв.
func ligatures(gsub []byte) map[[2]int]int {
	lookups := gsub[u16(gsub[8:]):]
	l := lookups[u16(lookups[2:]):]
	sub := l[u16(l[6:]):]
	cov := sub[u16(sub[2:]):]
	if u16(lookups) != 1 || u16(l) != 4 || u16(l[4:]) != 1 || u16(sub) != 1 || u16(cov) != 2 || u16(cov[2:]) != 1 || u16(cov[8:]) != 0 {
		panic("изменился формат GSUB")
	}
	out := map[[2]int]int{}
	for i := range u16(sub[4:]) {
		set := sub[u16(sub[6+i*2:]):]
		for j := range u16(set) {
			lig := set[u16(set[2+j*2:]):]
			if u16(lig[2:]) == 2 {
				out[[2]int{u16(cov[4:]) + i, u16(lig[4:])}] = u16(lig)
			}
		}
	}
	return out
}

func layers(colr []byte) map[int][]byte {
	if u16(colr) != 0 {
		panic("ожидается COLR v0")
	}
	base, records := colr[u32(colr[4:]):], colr[u32(colr[8:]):]
	out := map[int][]byte{}
	for i := range u16(colr[2:]) {
		b := base[i*6:]
		start := 4 * u16(b[2:])
		out[u16(b)] = records[start : start+4*u16(b[4:])]
	}
	return out
}

const resolution = 128

func render(f *sfnt.Font, layers, palette []byte) *image.RGBA {
	if len(layers) == 0 {
		panic("нет цветных слоёв")
	}
	im := image.NewRGBA(image.Rect(0, 0, resolution, resolution))
	var buf sfnt.Buffer
	z := vector.NewRasterizer(resolution, resolution)
	for ; len(layers) > 0; layers = layers[4:] {
		segs, err := f.LoadGlyph(&buf, sfnt.GlyphIndex(u16(layers)), fixed.I(resolution), nil)
		must(err)
		z.Reset(resolution, resolution)
		for _, s := range segs {
			var xy [6]float32
			for i, p := range s.Args {
				xy[2*i] = float32(p.X) / 64
				// В дизайне Twemoji центр расположен на 192 единицы выше
				// базовой линии при em=512. LoadGlyph уже перевернул ось Y.
				xy[2*i+1] = float32(p.Y)/64 + resolution*7/8
			}
			switch s.Op {
			case sfnt.SegmentOpMoveTo:
				z.MoveTo(xy[0], xy[1])
			case sfnt.SegmentOpLineTo:
				z.LineTo(xy[0], xy[1])
			case sfnt.SegmentOpQuadTo:
				z.QuadTo(xy[0], xy[1], xy[2], xy[3])
			case sfnt.SegmentOpCubeTo:
				z.CubeTo(xy[0], xy[1], xy[2], xy[3], xy[4], xy[5])
			}
		}
		c := palette[4*u16(layers[2:]):]
		z.Draw(im, im.Bounds(), image.NewUniform(color.NRGBA{R: c[2], G: c[1], B: c[0], A: c[3]}), image.Point{})
	}
	return im
}

func main() {
	data, err := os.ReadFile("../../third_party/twemoji-flags/TwemojiCountryFlags.woff2")
	must(err)
	ttf, err := font.ParseWOFF2(data)
	must(err)
	f, err := sfnt.Parse(ttf)
	must(err)
	lig := ligatures(table(ttf, "GSUB"))
	cols := layers(table(ttf, "COLR"))
	cpal := table(ttf, "CPAL")
	palette := cpal[u32(cpal[8:])+4*u16(cpal[12:]):]
	var glyph [26]int
	for i := range glyph {
		g, err := f.GlyphIndex(nil, 0x1f1e6+rune(i))
		must(err)
		glyph[i] = int(g)
	}
	sheets := map[int]*image.RGBA{}
	for _, size := range []int{16, 24, 32} {
		sheets[size] = image.NewRGBA(image.Rect(0, 0, 26*size, 26*size))
	}
	count := 0
	for y, a := range glyph {
		for x, b := range glyph {
			id, ok := lig[[2]int{a, b}]
			if !ok {
				continue
			}
			im := render(f, cols[id], palette)
			count++
			for size, sheet := range sheets {
				dst := image.Rect(x*size, y*size, (x+1)*size, (y+1)*size)
				draw.CatmullRom.Scale(sheet, dst, im, im.Bounds(), draw.Src, nil)
			}
		}
	}
	if count < 249 {
		panic("неполный набор флагов")
	}
	for size, sheet := range sheets {
		out, err := os.Create(fmt.Sprintf("../../cmd/xsteer-gui/flags/%d.png", size))
		must(err)
		must(png.Encode(out, sheet))
		must(out.Close())
	}
	fmt.Println("Флагов Twemoji", count)
}
