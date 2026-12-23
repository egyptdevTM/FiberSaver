package main

import (
	"math"
)

// rgba stores an unpremultiplied 8-bit color.
type rgba struct {
	r, g, b, a uint8
}

func rgb(hex uint32) rgba {
	return rgba{
		r: uint8((hex >> 16) & 0xFF),
		g: uint8((hex >> 8) & 0xFF),
		b: uint8(hex & 0xFF),
		a: 255,
	}
}

func rgbaHex(hex uint32, alpha uint8) rgba {
	return rgba{
		r: uint8((hex >> 16) & 0xFF),
		g: uint8((hex >> 8) & 0xFF),
		b: uint8(hex & 0xFF),
		a: alpha,
	}
}

func (c rgba) colorRef() uint32 {
	return uint32(c.r) | uint32(c.g)<<8 | uint32(c.b)<<16
}

func (c rgba) bgra() uint32 {
	return uint32(c.b) | uint32(c.g)<<8 | uint32(c.r)<<16 | uint32(c.a)<<24
}

func lerpColor(a, b rgba, t float64) rgba {
	if t <= 0 {
		return a
	}
	if t >= 1 {
		return b
	}
	return rgba{
		r: uint8(float64(a.r) + (float64(b.r)-float64(a.r))*t + 0.5),
		g: uint8(float64(a.g) + (float64(b.g)-float64(a.g))*t + 0.5),
		b: uint8(float64(a.b) + (float64(b.b)-float64(a.b))*t + 0.5),
		a: uint8(float64(a.a) + (float64(b.a)-float64(a.a))*t + 0.5),
	}
}

// uiPalette defines cohesive light and dark theme tokens matching FiberSaver's teal brand.
type uiPalette struct {
	dark       bool
	bg         rgba
	card       rgba
	cardBorder rgba
	cardHover  rgba
	heroStart  rgba
	heroEnd    rgba
	heroBorder rgba
	inputBg    rgba
	inputBord  rgba
	inputFocus rgba
	divider    rgba
	text       rgba
	textMuted  rgba
	textSubtle rgba
	accent     rgba
	accentHi   rgba
	accentDim  rgba
	accentText rgba
	trackBg    rgba
	warn       rgba
	warnBg     rgba
	danger     rgba
	dangerBg   rgba
	btnBg      rgba
	btnHover   rgba
	btnPress   rgba
	btnBorder  rgba
	segBg      rgba
	pillBg     rgba
	captionBg  uint32
	captionFg  uint32
	borderCol  uint32
}

func paletteForDarkMode(dark bool) uiPalette {
	if dark {
		return uiPalette{
			dark:       true,
			bg:         rgb(0x111618),
			card:       rgb(0x182024),
			cardBorder: rgb(0x28353B),
			cardHover:  rgb(0x1F2A2F),
			heroStart:  rgb(0x122728),
			heroEnd:    rgb(0x173134),
			heroBorder: rgb(0x245255),
			inputBg:    rgb(0x101619),
			inputBord:  rgb(0x32434B),
			inputFocus: rgb(0x14B8A6),
			divider:    rgb(0x243137),
			text:       rgb(0xEEF4F5),
			textMuted:  rgb(0xA4B5BC),
			textSubtle: rgb(0x748790),
			accent:     rgb(0x14B8A6),
			accentHi:   rgb(0x2DD4BF),
			accentDim:  rgbaHex(0x14B8A6, 42),
			accentText: rgb(0x062522),
			trackBg:    rgb(0x243238),
			warn:       rgb(0xF59E0B),
			warnBg:     rgbaHex(0xF59E0B, 40),
			danger:     rgb(0xF87171),
			dangerBg:   rgbaHex(0xEF4444, 42),
			btnBg:      rgb(0x202B30),
			btnHover:   rgb(0x28373E),
			btnPress:   rgb(0x1A2429),
			btnBorder:  rgb(0x34464E),
			segBg:      rgb(0x12191C),
			pillBg:     rgb(0x222E34),
			captionBg:  rgb(0x111618).colorRef(),
			captionFg:  rgb(0xEEF4F5).colorRef(),
			borderCol:  rgb(0x28353B).colorRef(),
		}
	}
	return uiPalette{
		dark:       false,
		bg:         rgb(0xF5F7F8),
		card:       rgb(0xFFFFFF),
		cardBorder: rgb(0xDCE4E7),
		cardHover:  rgb(0xF6F9FA),
		heroStart:  rgb(0xE8F6F4),
		heroEnd:    rgb(0xF4FBFA),
		heroBorder: rgb(0xB8E0DA),
		inputBg:    rgb(0xFFFFFF),
		inputBord:  rgb(0xC5D2D7),
		inputFocus: rgb(0x0F766E),
		divider:    rgb(0xE6ECEF),
		text:       rgb(0x132024),
		textMuted:  rgb(0x4D6169),
		textSubtle: rgb(0x71858E),
		accent:     rgb(0x0F766E),
		accentHi:   rgb(0x0D9488),
		accentDim:  rgbaHex(0x0F766E, 26),
		accentText: rgb(0xFFFFFF),
		trackBg:    rgb(0xE2EAED),
		warn:       rgb(0xB45309),
		warnBg:     rgbaHex(0xF59E0B, 34),
		danger:     rgb(0xB91C1C),
		dangerBg:   rgbaHex(0xEF4444, 28),
		btnBg:      rgb(0xFFFFFF),
		btnHover:   rgb(0xEFF4F6),
		btnPress:   rgb(0xE4ECEF),
		btnBorder:  rgb(0xCDD9DE),
		segBg:      rgb(0xEAF0F2),
		pillBg:     rgb(0xECF2F4),
		captionBg:  rgb(0xF3F6F7).colorRef(),
		captionFg:  rgb(0x132024).colorRef(),
		borderCol:  rgb(0xDCE4E7).colorRef(),
	}
}

// pixelBuf renders antialiased 2D shapes directly into a top-down BGRA buffer,
// avoiding Windows x64 float-ABI pitfalls from GDI+ flat syscalls.
type pixelBuf struct {
	w, h int
	pix  []uint32
}

func (b *pixelBuf) fill(c rgba) {
	v := c.bgra()
	for i := range b.pix {
		b.pix[i] = v
	}
}

func (b *pixelBuf) blend(x, y int, src rgba, alphaScale float64) {
	if x < 0 || y < 0 || x >= b.w || y >= b.h || alphaScale <= 0 {
		return
	}
	sa := (float64(src.a) / 255.0) * alphaScale
	if sa <= 0.002 {
		return
	}
	if sa >= 0.998 {
		b.pix[y*b.w+x] = rgba{src.r, src.g, src.b, 255}.bgra()
		return
	}
	idx := y*b.w + x
	dst := b.pix[idx]
	db := float64(dst & 0xFF)
	dg := float64((dst >> 8) & 0xFF)
	dr := float64((dst >> 16) & 0xFF)
	inv := 1.0 - sa
	nr := uint32(float64(src.r)*sa + dr*inv + 0.5)
	ng := uint32(float64(src.g)*sa + dg*inv + 0.5)
	nb := uint32(float64(src.b)*sa + db*inv + 0.5)
	b.pix[idx] = nb | (ng << 8) | (nr << 16) | 0xFF000000
}

// sdRoundRect returns the signed distance from (px, py) to a rounded box centered at (cx, cy).
func sdRoundRect(px, py, cx, cy, halfW, halfH, r float64) float64 {
	dx := math.Abs(px-cx) - (halfW - r)
	dy := math.Abs(py-cy) - (halfH - r)
	ox := math.Max(dx, 0)
	oy := math.Max(dy, 0)
	return math.Hypot(ox, oy) + math.Min(math.Max(dx, dy), 0) - r
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func (b *pixelBuf) drawRoundRect(x, y, w, h, radius int, fillTop, fillBot, border rgba, borderW float64) {
	if w <= 0 || h <= 0 {
		return
	}
	r := float64(radius)
	if maxR := math.Min(float64(w), float64(h)) * 0.5; r > maxR {
		r = maxR
	}
	cx := float64(x) + float64(w)*0.5
	cy := float64(y) + float64(h)*0.5
	hw := float64(w) * 0.5
	hh := float64(h) * 0.5

	x0 := x - 1
	if x0 < 0 {
		x0 = 0
	}
	y0 := y - 1
	if y0 < 0 {
		y0 = 0
	}
	x1 := x + w + 1
	if x1 > b.w {
		x1 = b.w
	}
	y1 := y + h + 1
	if y1 > b.h {
		y1 = b.h
	}

	hasBorder := border.a > 0 && borderW > 0
	hasFill := fillTop.a > 0 || fillBot.a > 0
	invH := 1.0
	if h > 1 {
		invH = 1.0 / float64(h-1)
	}
	for py := y0; py < y1; py++ {
		t := clamp01(float64(py-y) * invH)
		fc := fillTop
		if fillTop != fillBot {
			fc = lerpColor(fillTop, fillBot, t)
		}
		fpy := float64(py) + 0.5
		for px := x0; px < x1; px++ {
			d := sdRoundRect(float64(px)+0.5, fpy, cx, cy, hw, hh, r)
			if d > 1.0 {
				continue
			}
			outerA := clamp01(0.5 - d)
			if outerA <= 0 {
				continue
			}
			if hasBorder {
				innerA := clamp01(0.5 - (d + borderW))
				if hasFill && innerA > 0 {
					b.blend(px, py, fc, innerA)
				}
				ringA := outerA - innerA
				if ringA > 0 {
					b.blend(px, py, border, ringA)
				}
			} else if hasFill {
				b.blend(px, py, fc, outerA)
			}
		}
	}
}

func (b *pixelBuf) drawSoftShadow(x, y, w, h, radius, spread int, maxAlpha uint8) {
	if w <= 0 || h <= 0 || spread <= 0 || maxAlpha == 0 {
		return
	}
	r := float64(radius)
	if maxR := math.Min(float64(w), float64(h)) * 0.5; r > maxR {
		r = maxR
	}
	cx := float64(x) + float64(w)*0.5
	cy := float64(y) + float64(h)*0.5 + float64(spread)*0.35
	hw := float64(w) * 0.5
	hh := float64(h) * 0.5
	sp := float64(spread)

	x0 := x - spread
	if x0 < 0 {
		x0 = 0
	}
	y0 := y - spread
	if y0 < 0 {
		y0 = 0
	}
	x1 := x + w + spread
	if x1 > b.w {
		x1 = b.w
	}
	y1 := y + h + spread + 2
	if y1 > b.h {
		y1 = b.h
	}
	shadowCol := rgba{0, 0, 0, maxAlpha}
	for py := y0; py < y1; py++ {
		fpy := float64(py) + 0.5
		for px := x0; px < x1; px++ {
			d := sdRoundRect(float64(px)+0.5, fpy, cx, cy, hw, hh, r)
			if d >= sp {
				continue
			}
			var k float64
			if d <= 0 {
				k = 1.0
			} else {
				u := 1.0 - (d / sp)
				k = u * u
			}
			b.blend(px, py, shadowCol, k)
		}
	}
}

func (b *pixelBuf) fillCircle(cx, cy, radius float64, c rgba) {
	x0 := int(math.Floor(cx - radius - 1))
	y0 := int(math.Floor(cy - radius - 1))
	x1 := int(math.Ceil(cx + radius + 1))
	y1 := int(math.Ceil(cy + radius + 1))
	if x0 < 0 {
		x0 = 0
	}
	if y0 < 0 {
		y0 = 0
	}
	if x1 > b.w {
		x1 = b.w
	}
	if y1 > b.h {
		y1 = b.h
	}
	for py := y0; py < y1; py++ {
		fpy := float64(py) + 0.5
		for px := x0; px < x1; px++ {
			d := math.Hypot(float64(px)+0.5-cx, fpy-cy) - radius
			if d < 1.0 {
				b.blend(px, py, c, clamp01(0.5-d))
			}
		}
	}
}

func (b *pixelBuf) fillHLine(x, y, w int, c rgba) {
	if y < 0 || y >= b.h || w <= 0 {
		return
	}
	x0 := x
	if x0 < 0 {
		x0 = 0
	}
	x1 := x + w
	if x1 > b.w {
		x1 = b.w
	}
	for px := x0; px < x1; px++ {
		b.blend(px, y, c, 1.0)
	}
}

// drawBrandMark draws FiberSaver's rounded teal badge with an antialiased diamond ring and inner node.
func (b *pixelBuf) drawBrandMark(x, y, size int, dark bool) {
	top := rgb(0x14B8A6)
	bot := rgb(0x064E4A)
	if dark {
		top = rgb(0x14B8A6)
		bot = rgb(0x0B5C57)
	}
	rad := size / 4
	if rad < 4 {
		rad = 4
	}
	b.drawRoundRect(x, y, size, size, rad, top, bot, rgbaHex(0xFFFFFF, 56), 1.0)

	cx := float64(x) + float64(size)*0.5
	cy := float64(y) + float64(size)*0.5
	outer := float64(size) * 0.25
	inner := float64(size) * 0.095
	thick := math.Max(1.6, float64(size)*0.088)
	white := rgb(0xFFFFFF)
	mint := rgb(0x99F6E4)

	x0 := x + 1
	y0 := y + 1
	x1 := x + size - 1
	y1 := y + size - 1
	for py := y0; py < y1; py++ {
		dy := math.Abs(float64(py) + 0.5 - cy)
		for px := x0; px < x1; px++ {
			dx := math.Abs(float64(px) + 0.5 - cx)
			man := (dx + dy) * 0.70710678 // normalized L1 distance
			ringDist := math.Abs(man - outer*0.86)
			if ringDist < thick+1.0 {
				a := clamp01(thick*0.52 - ringDist + 0.5)
				b.blend(px, py, white, a)
			}
			coreDist := man - inner
			if coreDist < 1.0 {
				a := clamp01(0.5 - coreDist)
				b.blend(px, py, mint, a)
			}
		}
	}
}
