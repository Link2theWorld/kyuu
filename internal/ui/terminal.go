package ui

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// ColorMode controls terminal ANSI escape generation (PRD Section 11.10).
type ColorMode int

const (
	// ColorModeAuto detects color capability from TTY status and NO_COLOR / COLORTERM / TERM env vars.
	ColorModeAuto ColorMode = iota
	// ColorModePlain emits zero ANSI escape sequences (used for NO_COLOR and non-TTY streams).
	ColorModePlain
	// ColorMode16 emits standard 16-color ANSI codes (INTRUSION red-bg reverse, CRITICAL/HIGH yellow, PASS green).
	ColorMode16
	// ColorModeTrueColor emits 24-bit RGB ANSI codes using exact PRD 11.3 hex values.
	ColorModeTrueColor
)

// String returns a readable name for ColorMode.
func (m ColorMode) String() string {
	switch m {
	case ColorModePlain:
		return "plain"
	case ColorMode16:
		return "ansi16"
	case ColorModeTrueColor:
		return "truecolor"
	default:
		return "auto"
	}
}

// TTYChecker allows custom writers in tests to declare TTY capability without opening a pty.
type TTYChecker interface {
	IsTTY() bool
}

// IsWriterTTY reports whether w is attached to an interactive character-device terminal.
func IsWriterTTY(w io.Writer) bool {
	if w == nil {
		return false
	}
	if tc, ok := w.(TTYChecker); ok {
		return tc.IsTTY()
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}

// DetectColorMode resolves the terminal ColorMode for w using current process environment variables.
func DetectColorMode(w io.Writer) ColorMode {
	return DetectColorModeWithEnv(IsWriterTTY(w), os.LookupEnv)
}

// DetectColorModeWithEnv determines terminal color support per PRD Section 11.10:
// 1. Strict NO_COLOR support: if NO_COLOR is set and non-empty, always return ColorModePlain.
// 2. Non-TTY writers (pipes, files, buffers) or TERM=dumb always return ColorModePlain.
// 3. COLORTERM containing "truecolor" or "24bit" returns ColorModeTrueColor.
// 4. Otherwise an interactive TTY falls back to ColorMode16.
func DetectColorModeWithEnv(isTTY bool, lookupEnv func(string) (string, bool)) ColorMode {
	if lookupEnv != nil {
		if val, ok := lookupEnv("NO_COLOR"); ok && val != "" {
			return ColorModePlain
		}
	}
	if !isTTY {
		return ColorModePlain
	}
	if lookupEnv != nil {
		if term, ok := lookupEnv("TERM"); ok && strings.EqualFold(strings.TrimSpace(term), "dumb") {
			return ColorModePlain
		}
		if ct, ok := lookupEnv("COLORTERM"); ok {
			lower := strings.ToLower(ct)
			if strings.Contains(lower, "truecolor") || strings.Contains(lower, "24bit") {
				return ColorModeTrueColor
			}
		}
	}
	return ColorMode16
}

const ansiReset = "\x1b[0m"

// Styler applies PRD 11.3 & 11.10 color rules to terminal strings.
// Blinking sequences (\x1b[5m) are strictly never emitted (PRD 11.7 & 11.8).
type Styler struct {
	Mode    ColorMode
	Palette Palette
}

// NewStyler constructs a Styler for the given mode and palette.
func NewStyler(mode ColorMode, palette Palette) Styler {
	if mode == ColorModeAuto {
		mode = ColorModePlain
	}
	if palette.Accent == "" {
		palette = LightPalette()
	}
	return Styler{
		Mode:    mode,
		Palette: palette,
	}
}

func fgTrueColor(hexColor string) string {
	r, g, b, ok := ParseHexRGB(hexColor)
	if !ok {
		return ""
	}
	return fmt.Sprintf("\x1b[38;2;%d;%d;%dm", r, g, b)
}

func bgTrueColor(hexColor string) string {
	r, g, b, ok := ParseHexRGB(hexColor)
	if !ok {
		return ""
	}
	return fmt.Sprintf("\x1b[48;2;%d;%d;%dm", r, g, b)
}

func wrapANSI(seq, text string) string {
	if seq == "" || text == "" {
		return text
	}
	return seq + text + ansiReset
}

// Primary styles titles and numeric figures using onSurface in truecolor and default color in 16-color/plain.
func (s Styler) Primary(text string) string {
	if s.Mode == ColorModeTrueColor {
		return wrapANSI("\x1b[1m"+fgTrueColor(s.Palette.Text.OnSurface), text)
	}
	return text
}

// Secondary styles labels and secondary metadata using onSurfaceVariant in truecolor and default color in 16-color/plain.
func (s Styler) Secondary(text string) string {
	if s.Mode == ColorModeTrueColor {
		return wrapANSI(fgTrueColor(s.Palette.Text.OnSurfaceVariant), text)
	}
	return text
}

// Accent styles the single primary interactive marker or badge (never used for risk levels or numbers per PRD 11.3).
func (s Styler) Accent(text string) string {
	if s.Mode == ColorModeTrueColor {
		return wrapANSI(fgTrueColor(s.Palette.Accent), text)
	}
	return text
}

// Success styles PASS items and added diff lines (+) per PRD 11.3 & 11.10.
func (s Styler) Success(text string) string {
	switch s.Mode {
	case ColorModeTrueColor:
		return wrapANSI(fgTrueColor(s.Palette.Status.Success), text)
	case ColorMode16:
		return wrapANSI("\x1b[32m", text)
	default:
		return text
	}
}

// Warning styles CRITICAL / HIGH risks, partial/failed Zero Trust segments, and operational errors.
func (s Styler) Warning(text string) string {
	switch s.Mode {
	case ColorModeTrueColor:
		return wrapANSI(fgTrueColor(s.Palette.Status.Warning), text)
	case ColorMode16:
		return wrapANSI("\x1b[33m", text)
	default:
		return text
	}
}

// Inset styles unassessed (N/A) Zero Trust track segments (PRD 11.2 & 11.8).
func (s Styler) Inset(text string) string {
	if s.Mode == ColorModeTrueColor {
		return wrapANSI(fgTrueColor(s.Palette.Text.OnSurfaceVariant)+bgTrueColor(s.Palette.Surfaces.Inset), text)
	}
	return text
}

// IntrusionBadge styles the reverse-video " INTRUSION " label exclusively with error / errorContainer (PRD 11.3, 11.6, 11.10).
func (s Styler) IntrusionBadge(label string) string {
	if label == "" {
		label = " INTRUSION "
	}
	switch s.Mode {
	case ColorModeTrueColor:
		// PRD 11.3: error (#BA1A1A / #FFB4AB) + errorContainer (#FFDAD6 / #93000A) reverse badge.
		return wrapANSI("\x1b[1m"+fgTrueColor(s.Palette.Status.Error)+bgTrueColor(s.Palette.Status.ErrorContainer), label)
	case ColorMode16:
		// PRD 11.10: 16-color INTRUSION uses red-background reverse video (红底反色).
		return wrapANSI("\x1b[1;31;7m", label)
	default:
		return label
	}
}

// IntrusionSurface styles lines inside an Intrusion Alert card (PRD 11.3: whole card filled with errorContainer).
func (s Styler) IntrusionSurface(text string) string {
	switch s.Mode {
	case ColorModeTrueColor:
		return wrapANSI(fgTrueColor(s.Palette.Status.OnErrorContainer)+bgTrueColor(s.Palette.Status.ErrorContainer), text)
	default:
		return text
	}
}

// RiskLabel styles a risk level text tag (and optional glyph) strictly per PRD 11.3 & 11.10:
// - INTRUSION: error / errorContainer reverse badge
// - CRITICAL: warning + warningContainer small tag (truecolor), yellow (16-color)
// - HIGH: warning (truecolor), yellow (16-color)
// - PASS: success (truecolor), green (16-color)
// - MEDIUM / LOW / RECON / N/A: onSurfaceVariant (truecolor), default color (16-color)
func (s Styler) RiskLabel(level core.RiskLevel, text string) string {
	switch level {
	case core.RiskIntrusion:
		return s.IntrusionBadge(text)
	case core.RiskCritical:
		switch s.Mode {
		case ColorModeTrueColor:
			return wrapANSI(fgTrueColor(s.Palette.Status.Warning)+bgTrueColor(s.Palette.Status.WarningContainer), text)
		case ColorMode16:
			return wrapANSI("\x1b[33m", text)
		default:
			return text
		}
	case core.RiskHigh:
		return s.Warning(text)
	case core.RiskPass:
		return s.Success(text)
	default: // MEDIUM, LOW, RECON, N/A
		return s.Secondary(text)
	}
}
