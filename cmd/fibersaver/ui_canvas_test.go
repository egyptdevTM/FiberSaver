package main

import "testing"

func TestPixelBufRoundRectAndBlend(t *testing.T) {
	buf := pixelBuf{w: 64, h: 64, pix: make([]uint32, 64*64)}
	p := paletteForDarkMode(true)
	buf.fill(p.bg)
	buf.drawSoftShadow(8, 8, 48, 48, 10, 4, 48)
	buf.drawRoundRect(8, 8, 48, 48, 10, p.card, p.card, p.cardBorder, 1.0)
	buf.drawBrandMark(16, 16, 28, true)

	// Center of card should be painted with card background, not left blank.
	if got := buf.pix[32*64+50]; got == 0 || got == p.bg.bgra() {
		t.Fatalf("expected painted card interior, got 0x%08X", got)
	}
	// Outer corner (0,0) should remain background.
	if got := buf.pix[0]; got != p.bg.bgra() {
		t.Fatalf("expected outer corner background 0x%08X, got 0x%08X", p.bg.bgra(), got)
	}
	// Brand badge center-left should be teal/white, not card background.
	if got := buf.pix[22*64+24]; got == p.card.bgra() {
		t.Fatalf("expected brand mark pixel to differ from card")
	}
}

func TestPalettesHaveDistinctContrast(t *testing.T) {
	light := paletteForDarkMode(false)
	dark := paletteForDarkMode(true)
	if light.bg == dark.bg || light.text == dark.text {
		t.Fatal("light and dark palettes must differ")
	}
	if light.accent == light.card || dark.accent == dark.card {
		t.Fatal("accent color must contrast with card surface")
	}
}
