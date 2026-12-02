package gui

import (
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
)

// compactTheme provides a dense, networking-utility look with configurable light/dark/system mode.
type compactTheme struct {
	base fyne.Theme
	mode string // "system", "light", "dark"
}

func newCompactTheme(mode string) *compactTheme {
	return &compactTheme{
		base: theme.DefaultTheme(),
		mode: mode,
	}
}

func (t *compactTheme) setMode(mode string) {
	t.mode = mode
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
	switch name {
	case theme.SizeNameText:
		return 12.5
	case theme.SizeNameCaptionText:
		return 11
	case theme.SizeNameHeadingText:
		return 18
	case theme.SizeNameSubHeadingText:
		return 14.5
	case theme.SizeNamePadding:
		return 3.5
	case theme.SizeNameInnerPadding:
		return 5
	case theme.SizeNameLineSpacing:
		return 2.5
	default:
		return t.base.Size(name)
	}
}
