package main

import (
	"testing"

	"github.com/splify2/xsteer/xlink"
)

func TestEveryFlag(t *testing.T) {
	for _, size := range []int{16, 24, 32} {
		sheet, err := readSheet(size)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range xlink.Countries {
			rect := flagRect(c.Code, size)
			visible := 0
			for y := rect.Min.Y; y < rect.Max.Y; y++ {
				for x := rect.Min.X; x < rect.Max.X; x++ {
					if sheet.NRGBAAt(x, y).A > 128 {
						visible++
					}
				}
			}
			// У флага Непала два треугольных вымпела.
			if c.Code == "NP" {
				if visible < size*size/10 || sheet.NRGBAAt(rect.Max.X-2, rect.Min.Y+size/2).A != 0 {
					t.Errorf("форма флага Непала %d", size)
				}
			} else if visible < size*size/4 {
				t.Errorf("%s %d", c.Code, size)
			}
		}
		fi := flagRect("FI", size)
		blue := sheet.NRGBAAt(fi.Min.X+size/3, fi.Min.Y+size/2)
		if blue.B <= blue.R || blue.A < 200 {
			t.Fatal("цвет креста Финляндии", blue)
		}
	}
}
