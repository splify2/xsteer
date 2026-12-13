package main

import (
	"embed"
	"fmt"
	"image"
	"image/png"

	"github.com/splify2/xsteer/xlink"
)

//go:generate go -C ../../contrib/flags run .
//go:embed flags/*.png
var flagFiles embed.FS

func readSheet(size int) (*image.NRGBA, error) {
	f, err := flagFiles.Open(fmt.Sprintf("flags/%d.png", size))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	img, err := png.Decode(f)
	if err != nil {
		return nil, err
	}
	sheet, ok := img.(*image.NRGBA)
	if !ok || img.Bounds() != image.Rect(0, 0, size*26, size*26) {
		return nil, fmt.Errorf("неверный формат флагов %d", size)
	}
	return sheet, nil
}

func flagRect(country string, size int) image.Rectangle {
	if xlink.CountryName(country) == "" {
		return image.Rectangle{}
	}
	x, y := int(country[1]-'A')*size, int(country[0]-'A')*size
	return image.Rect(x, y, x+size, y+size)
}
