package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
)

func main() {
	const size = 256
	img := image.NewNRGBA(image.Rect(0, 0, size, size))

	bgTop := color.NRGBA{R: 15, G: 41, B: 74, A: 255}
	bgBot := color.NRGBA{R: 25, G: 84, B: 140, A: 255}
	accent := color.NRGBA{R: 56, G: 189, B: 248, A: 255}
	white := color.NRGBA{R: 245, G: 250, B: 255, A: 255}

	cx, cy := float64(size)/2, float64(size)/2
	radius := 116.0

	for y := 0; y < size; y++ {
		t := float64(y) / float64(size-1)
		bg := lerpColor(bgTop, bgBot, t)
		for x := 0; x < size; x++ {
			if inRoundedRect(float64(x), float64(y), 12, 12, float64(size-24), float64(size-24), 36) {
				img.SetNRGBA(x, y, bg)
			}
		}
	}

	// Outer network ring & signal arcs
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			dx, dy := float64(x)-cx, float64(y)-cy
			d := math.Hypot(dx, dy)
			if d >= 74 && d <= 82 {
				img.SetNRGBA(x, y, accent)
			}
			if d >= 48 && d <= 55 {
				img.SetNRGBA(x, y, white)
			}
			if d <= 20 {
				img.SetNRGBA(x, y, accent)
			}
			// 3 radial spokes at 0, 120, 240 deg
			if d >= 20 && d <= 76 {
				ang := math.Atan2(dy, dx)
				for _, target := range []float64{-math.Pi / 2, math.Pi / 6, 5 * math.Pi / 6} {
					diff := math.Abs(angleDiff(ang, target))
					if diff*d < 4.5 {
						img.SetNRGBA(x, y, white)
					}
				}
			}
		}
	}

	// Endpoint nodes at ring
	for _, target := range []float64{-math.Pi / 2, math.Pi / 6, 5 * math.Pi / 6} {
		nx := cx + 78*math.Cos(target)
		ny := cy + 78*math.Sin(target)
		drawDisc(img, nx, ny, 14, white)
		drawDisc(img, nx, ny, 8, bgTop)
	}
	_ = radius

	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, img); err != nil {
		panic(err)
	}
	pngBytes := pngBuf.Bytes()

	for _, p := range []string{
		filepath.Join("assets", "icon.png"),
		filepath.Join("internal", "gui", "icon.png"),
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			panic(err)
		}
		if err := os.WriteFile(p, pngBytes, 0o644); err != nil {
			panic(err)
		}
	}

	icoBytes := buildICOFromPNG(pngBytes, size, size)
	if err := os.WriteFile(filepath.Join("assets", "icon.ico"), icoBytes, 0o644); err != nil {
		panic(err)
	}
	fmt.Println("Generated assets/icon.png, internal/gui/icon.png, assets/icon.ico")
}

func buildICOFromPNG(pngData []byte, w, h int) []byte {
	var buf bytes.Buffer
	// ICONDIR: reserved(2)=0, type(2)=1, count(2)=1
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))

	wb := byte(w)
	if w >= 256 {
		wb = 0
	}
	hb := byte(h)
	if h >= 256 {
		hb = 0
	}
	// ICONDIRENTRY (16 bytes)
	buf.WriteByte(wb)
	buf.WriteByte(hb)
	buf.WriteByte(0)
	buf.WriteByte(0)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(32))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(pngData)))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(6+16))
	buf.Write(pngData)
	return buf.Bytes()
}

func lerpColor(a, b color.NRGBA, t float64) color.NRGBA {
	return color.NRGBA{
		R: uint8(float64(a.R)*(1-t) + float64(b.R)*t),
		G: uint8(float64(a.G)*(1-t) + float64(b.G)*t),
		B: uint8(float64(a.B)*(1-t) + float64(b.B)*t),
		A: 255,
	}
}

func inRoundedRect(x, y, rx, ry, rw, rh, r float64) bool {
	if x < rx || x > rx+rw || y < ry || y > ry+rh {
		return false
	}
	cx := math.Max(rx+r, math.Min(x, rx+rw-r))
	cy := math.Max(ry+r, math.Min(y, ry+rh-r))
	return math.Hypot(x-cx, y-cy) <= r
}

func angleDiff(a, b float64) float64 {
	d := math.Mod(a-b+3*math.Pi, 2*math.Pi) - math.Pi
	return d
}

func drawDisc(img *image.NRGBA, cx, cy, r float64, c color.NRGBA) {
	for y := int(cy - r - 1); y <= int(cy+r+1); y++ {
		for x := int(cx - r - 1); x <= int(cx+r+1); x++ {
			if math.Hypot(float64(x)-cx, float64(y)-cy) <= r {
				img.SetNRGBA(x, y, c)
			}
		}
	}
}
