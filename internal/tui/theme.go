package tui

import (
	"fmt"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

// Theme holds the Myntra tonal surface hierarchy, accent, and semantic status tokens for TUI rendering.
// Color values mirror KYUU's canonical Myntra design tokens (light & dark, neutral & rose-tinted)
// and strictly reserve error tokens exclusively for INTRUSION alerts.
type Theme struct {
	Mode      ui.ThemeMode
	AccentKey ui.AccentName
	Tinted    bool
	ColorMode ui.ColorMode

	// Surfaces (monotonic dark progression: page -> chrome -> card -> block -> inset).
	PageBg    string
	ChromeBg  string
	CardBg    string
	BlockBg   string
	InsetBg   string
	OverlayBg string

	// Text & Accent.
	Ink    string
	Muted  string
	Accent string

	// Fixed semantic status tokens (seed-independent).
	SuccessFg string
	SuccessBg string
	SuccessOn string

	WarningFg string
	WarningBg string
	WarningOn string

	ErrorFg string
	ErrorBg string
	ErrorOn string
}

// NewTheme constructs a Myntra Theme for mode ("dark" or "light"), accent, tinted flag, and ColorMode.
func NewTheme(mode ui.ThemeMode, accent ui.AccentName, tinted bool, colorMode ui.ColorMode) Theme {
	if mode != ui.ThemeLight && mode != ui.ThemeDark {
		mode = ui.ThemeDark
	}
	if !ui.IsAllowedAccent(string(accent)) || accent == "" {
		accent = ui.AccentRose
	}
	if colorMode == ui.ColorModeAuto {
		colorMode = ui.ColorModePlain
	}

	t := Theme{
		Mode:      mode,
		AccentKey: accent,
		Tinted:    tinted,
		ColorMode: colorMode,
	}

	if mode == ui.ThemeLight {
		if tinted && accent == ui.AccentRose {
			t.PageBg = "#F5ECED"
			t.ChromeBg = "#ECE2E4"
			t.CardBg = "#FFF8F8"
			t.BlockBg = "#F5ECED"
			t.InsetBg = "#EAE0E1"
			t.OverlayBg = "#FFF8F8"
			t.Ink = "#24191C"
			t.Muted = "#564148"
		} else {
			t.PageBg = "#F2F1F5"
			t.ChromeBg = "#E8E7EC"
			t.CardBg = "#FAFAFC"
			t.BlockBg = "#F0EFF3"
			t.InsetBg = "#E5E4EA"
			t.OverlayBg = "#FAFAFC"
			t.Ink = "#1A1A1F"
			t.Muted = "#5B5B66"
		}
		t.SuccessFg = "#1E7E34"
		t.SuccessBg = "#DCF0DF"
		t.SuccessOn = "#114E20"
		t.WarningFg = "#9A5500"
		t.WarningBg = "#FBE5CC"
		t.WarningOn = "#593000"
		t.ErrorFg = "#BA1A1A"
		t.ErrorBg = "#FFDAD6"
		t.ErrorOn = "#7A0D0E"
		switch accent {
		case ui.AccentBlue:
			t.Accent = "#0070E0"
		case ui.AccentPurple:
			t.Accent = "#7C3AED"
		case ui.AccentGreen:
			t.Accent = "#1E7E34"
		case ui.AccentYellow:
			t.Accent = "#9A6F00"
		case ui.AccentMonochrome:
			t.Accent = t.Ink
		default:
			t.Accent = "#B83A73"
		}
		return t
	}

	// Dark mode (default for full-screen terminal ergonomics).
	if tinted && accent == ui.AccentRose {
		t.PageBg = "#161213"
		t.ChromeBg = "#1E1A1B"
		t.CardBg = "#292526"
		t.BlockBg = "#363132"
		t.InsetBg = "#443F40"
		t.OverlayBg = "#363132"
		t.Ink = "#FFF4F5"
		t.Muted = "#DCBFC7"
	} else {
		t.PageBg = "#0F0F12"
		t.ChromeBg = "#16161B"
		t.CardBg = "#202026"
		t.BlockBg = "#2B2B33"
		t.InsetBg = "#383842"
		t.OverlayBg = "#2B2B33"
		t.Ink = "#F5F5F8"
		t.Muted = "#AEAEC0"
	}
	t.SuccessFg = "#78DC82"
	t.SuccessBg = "#1D3B23"
	t.SuccessOn = "#CEF3D2"
	t.WarningFg = "#FFB866"
	t.WarningBg = "#4A2E14"
	t.WarningOn = "#FFE2C2"
	t.ErrorFg = "#FFB4AB"
	t.ErrorBg = "#5C171B"
	t.ErrorOn = "#FFDAD6"
	switch accent {
	case ui.AccentBlue:
		t.Accent = "#5CA8FF"
	case ui.AccentPurple:
		t.Accent = "#C4A5FF"
	case ui.AccentGreen:
		t.Accent = "#5ED97B"
	case ui.AccentYellow:
		t.Accent = "#E8BE4B"
	case ui.AccentMonochrome:
		t.Accent = t.Ink
	default:
		t.Accent = "#E06B9E"
	}
	return t
}

// ToggleMode flips between Myntra dark and light themes while keeping accent and color capability.
func (t Theme) ToggleMode() Theme {
	next := ui.ThemeLight
	if t.Mode == ui.ThemeLight {
		next = ui.ThemeDark
	}
	return NewTheme(next, t.AccentKey, t.Tinted, t.ColorMode)
}

const ansiReset = "\x1b[0m"

func fgHex(hex string) string {
	r, g, b, ok := ui.ParseHexRGB(hex)
	if !ok {
		return ""
	}
	return fmt.Sprintf("\x1b[38;2;%d;%d;%dm", r, g, b)
}

func bgHex(hex string) string {
	r, g, b, ok := ui.ParseHexRGB(hex)
	if !ok {
		return ""
	}
	return fmt.Sprintf("\x1b[48;2;%d;%d;%dm", r, g, b)
}

func (t Theme) paint(fg, bg string, bold bool, ansi16, text string) string {
	if text == "" || t.ColorMode == ui.ColorModePlain {
		return text
	}
	if t.ColorMode == ui.ColorMode16 {
		if ansi16 == "" {
			return text
		}
		return ansi16 + text + ansiReset
	}
	var b strings.Builder
	if bold {
		b.WriteString("\x1b[1m")
	}
	if fg != "" {
		b.WriteString(fgHex(fg))
	}
	if bg != "" {
		b.WriteString(bgHex(bg))
	}
	if b.Len() == 0 {
		return text
	}
	b.WriteString(text)
	b.WriteString(ansiReset)
	return b.String()
}

// StyleChrome paints top/bottom chrome bar text.
func (t Theme) StyleChrome(text string, bold bool) string {
	a16 := ""
	if bold {
		a16 = "\x1b[1m"
	}
	return t.paint(t.Ink, t.ChromeBg, bold, a16, text)
}

// StyleCard paints primary card surface content.
func (t Theme) StyleCard(text string, bold bool) string {
	a16 := ""
	if bold {
		a16 = "\x1b[1m"
	}
	return t.paint(t.Ink, t.CardBg, bold, a16, text)
}

// StyleMuted paints secondary metadata text.
func (t Theme) StyleMuted(text string) string {
	return t.paint(t.Muted, "", false, "\x1b[2m", text)
}

// StylePrimary paints high-contrast primary foreground text.
func (t Theme) StylePrimary(text string, bold bool) string {
	a16 := ""
	if bold {
		a16 = "\x1b[1m"
	}
	return t.paint(t.Ink, "", bold, a16, text)
}

// StyleAccent paints the active interactive focus/selection pill marker.
func (t Theme) StyleAccent(text string, bold bool) string {
	a16 := "\x1b[35m"
	if bold {
		a16 = "\x1b[1;35m"
	}
	return t.paint(t.Accent, "", bold, a16, text)
}

// StyleSelectedRow paints a highlighted list/graph row using Myntra's elevated block surface.
func (t Theme) StyleSelectedRow(text string) string {
	return t.paint(t.Ink, t.BlockBg, true, "\x1b[1;7m", text)
}

// StyleOverlay paints a floating modal dialog surface.
func (t Theme) StyleOverlay(text string, bold bool) string {
	a16 := "\x1b[7m"
	if bold {
		a16 = "\x1b[1;7m"
	}
	return t.paint(t.Ink, t.OverlayBg, bold, a16, text)
}

// StyleSuccess paints PASS / active-mitigated status text.
func (t Theme) StyleSuccess(text string, pill bool) string {
	if pill {
		return t.paint(t.SuccessOn, t.SuccessBg, true, "\x1b[1;32m", text)
	}
	return t.paint(t.SuccessFg, "", false, "\x1b[32m", text)
}

// StyleWarning paints CRITICAL/HIGH/pending status text.
func (t Theme) StyleWarning(text string, pill bool) string {
	if pill {
		return t.paint(t.WarningOn, t.WarningBg, true, "\x1b[1;33m", text)
	}
	return t.paint(t.WarningFg, "", false, "\x1b[33m", text)
}

// StyleIntrusion paints INTRUSION alerts strictly using the reserved error palette.
func (t Theme) StyleIntrusion(text string) string {
	return t.paint(t.ErrorOn, t.ErrorBg, true, "\x1b[1;31;7m", text)
}

// StyleRisk maps a core.RiskLevel onto its exact Myntra semantic presentation.
func (t Theme) StyleRisk(level core.RiskLevel, text string) string {
	switch level {
	case core.RiskIntrusion:
		return t.StyleIntrusion(text)
	case core.RiskCritical:
		return t.StyleWarning(text, true)
	case core.RiskHigh:
		return t.StyleWarning(text, false)
	case core.RiskPass:
		return t.StyleSuccess(text, false)
	default:
		return t.StyleMuted(text)
	}
}
