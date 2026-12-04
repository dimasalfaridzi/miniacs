package gui

import (
	"image/color"
	"sync"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"

	"miniacs/internal/config"
)

var (
	uiScaleMu sync.RWMutex
	uiScale   float32 = 1.0
)

func setUIScale(s float32) {
	norm := float32(config.NormalizeUIScale(float64(s)))
	uiScaleMu.Lock()
	uiScale = norm
	uiScaleMu.Unlock()
}

func currentUIScale() float32 {
	uiScaleMu.RLock()
	s := uiScale
	uiScaleMu.RUnlock()
	if s <= 0 {
		return 1.0
	}
	return s
}

func sc(v float32) float32 {
	return v * currentUIScale()
}

// compactTheme provides a dense, networking-utility look with configurable light/dark/system mode
// and a user-configurable UI scale multiplier for low-resolution and HiDPI displays.
type compactTheme struct {
	base  fyne.Theme
	mode  string // "system", "light", "dark"
	scale float32
}

func newCompactTheme(mode string, scale float32) *compactTheme {
	norm := float32(config.NormalizeUIScale(float64(scale)))
	setUIScale(norm)
	return &compactTheme{
		base:  theme.DefaultTheme(),
		mode:  mode,
		scale: norm,
	}
}

func (t *compactTheme) setMode(mode string) {
	t.mode = mode
}

func (t *compactTheme) setScale(scale float32) {
	norm := float32(config.NormalizeUIScale(float64(scale)))
	t.scale = norm
	setUIScale(norm)
}

func (t *compactTheme) effectiveVariant(v fyne.ThemeVariant) fyne.ThemeVariant {
	switch t.mode {
	case "light":
		return theme.VariantLight
	case "dark":
		return theme.VariantDark
	default:
		return v
	}
}

func (t *compactTheme) Color(name fyne.ThemeColorName, variant fyne.ThemeVariant) color.Color {
	return t.base.Color(name, t.effectiveVariant(variant))
}

func (t *compactTheme) Font(style fyne.TextStyle) fyne.Resource {
	return t.base.Font(style)
}

func (t *compactTheme) Icon(name fyne.ThemeIconName) fyne.Resource {
	return t.base.Icon(name)
}

func (t *compactTheme) Size(name fyne.ThemeSizeName) float32 {
	scale := t.scale
	if scale <= 0 {
		scale = 1.0
	}
	var base float32
	switch name {
	case theme.SizeNameText:
		base = 12.5
	case theme.SizeNameCaptionText:
		base = 11
	case theme.SizeNameHeadingText:
		base = 18
	case theme.SizeNameSubHeadingText:
		base = 14.5
	case theme.SizeNamePadding:
		base = 3.5
	case theme.SizeNameInnerPadding:
		base = 5
	case theme.SizeNameLineSpacing:
		base = 2.5
	default:
		base = t.base.Size(name)
	}
	return base * scale
}
