//go:build ignore

// genassets draws the placeholder logos of the MSIX package: a white shield
// with a dark slot on a blue square. Plain original design, replace it with
// real artwork before a Store release.
//
//	go run packaging/msix/genassets.go packaging/msix/Assets
package main

import (
	"image"
	"image/color"
	"image/png"
	"log"
	"math"
	"os"
	"path/filepath"
)

var (
	blue  = color.RGBA{0x1f, 0x4e, 0x8c, 0xff}
	clear = color.RGBA{}
)

// inShield reports whether the point (x, y), both in 0..1, is inside the shield.
func inShield(x, y float64) bool {
	const top, mid, bottom = 0.18, 0.55, 0.86
	dx := math.Abs(x - 0.5)
	switch {
	case y < top || y > bottom:
		return false
	case y <= mid:
		return dx <= 0.30
	default: // narrows to a point
		return dx <= 0.30*(bottom-y)/(bottom-mid)
	}
}

func inSlot(x, y float64) bool { // the "blocked" bar across the shield
	return y > 0.42 && y < 0.52 && math.Abs(x-0.5) < 0.18
}

func draw(w, h int, background color.RGBA) *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	side := float64(h) // the shield is drawn in a centred square
	off := (float64(w) - side) / 2
	const ss = 4 // supersampling for smooth edges
	for py := 0; py < h; py++ {
		for px := 0; px < w; px++ {
			hit, slot := 0, 0
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					x := (float64(px) + (float64(sx)+0.5)/ss - off) / side
					y := (float64(py) + (float64(sy)+0.5)/ss) / side
					if inShield(x, y) {
						if inSlot(x, y) {
							slot++
						} else {
							hit++
						}
					}
				}
			}
			n := float64(ss * ss)
			fw, fs := float64(hit)/n, float64(slot)/n
			fb := 1 - fw - fs
			slotC := blue
			bgA := float64(background.A) / 255
			a := fb*bgA + fw + fs
			c := color.RGBA{}
			if a > 0 {
				c = color.RGBA{
					R: uint8(math.Round((float64(background.R)*fb*bgA + 255*fw + float64(slotC.R)*fs) / a)),
					G: uint8(math.Round((float64(background.G)*fb*bgA + 255*fw + float64(slotC.G)*fs) / a)),
					B: uint8(math.Round((float64(background.B)*fb*bgA + 255*fw + float64(slotC.B)*fs) / a)),
					A: uint8(math.Round(a * 255)),
				}
			}
			// premultiply for image.RGBA
			c.R = uint8(math.Round(float64(c.R) * a))
			c.G = uint8(math.Round(float64(c.G) * a))
			c.B = uint8(math.Round(float64(c.B) * a))
			img.SetRGBA(px, py, c)
		}
	}
	return img
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: go run genassets.go <output folder>")
	}
	out := os.Args[1]
	files := []struct {
		name string
		w, h int
		bg   color.RGBA
	}{
		{"StoreLogo.png", 50, 50, blue},
		{"Square44x44Logo.png", 44, 44, blue},
		{"Square44x44Logo.targetsize-44_altform-unplated.png", 44, 44, clear},
		{"Square150x150Logo.png", 150, 150, blue},
		{"Wide310x150Logo.png", 310, 150, blue},
	}
	for _, f := range files {
		fh, err := os.Create(filepath.Join(out, f.name))
		if err != nil {
			log.Fatal(err)
		}
		if err := png.Encode(fh, draw(f.w, f.h, f.bg)); err != nil {
			log.Fatal(err)
		}
		if err := fh.Close(); err != nil {
			log.Fatal(err)
		}
	}
}
