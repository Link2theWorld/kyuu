package ui

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// ThemeMode selects between Myntra light and dark surface hierarchies (PRD 11.2 & 11.3).
type ThemeMode string

const (
	ThemeLight ThemeMode = "light"
	ThemeDark  ThemeMode = "dark"
)

// AccentStyle models Myntra accent presentation styles (PRD 11.3).
type AccentStyle string

const (
	AccentStyleVivid      AccentStyle = "vivid"
	AccentStyleTinted     AccentStyle = "tinted"
	AccentStyleSoft       AccentStyle = "soft"
	AccentStyleMonochrome AccentStyle = "monochrome"
)

// AccentName enumerates permitted accent choices per PRD 11.3.
// Note: red, pink, and orange are explicitly prohibited so status colors stay unambiguous.
type AccentName string

const (
	AccentRose       AccentName = "rose" // Default Myntra #B83A73 / #C84780
	AccentBlue       AccentName = "blue"
	AccentPurple     AccentName = "purple"
	AccentGreen      AccentName = "green"
	AccentYellow     AccentName = "yellow"
	AccentMonochrome AccentName = "monochrome"
)

// IsAllowedAccent validates accent names, rejecting red, pink, and orange per PRD 11.3.
func IsAllowedAccent(name string) bool {
	switch AccentName(strings.ToLower(strings.TrimSpace(name))) {
	case "", AccentRose, AccentBlue, AccentPurple, AccentGreen, AccentYellow, AccentMonochrome:
		return true
	default:
		return false
	}
}

// DividerOpacity is the fixed 14% alpha over onSurface for dividers (PRD 11.2).
const DividerOpacity = 0.14

// TypographyScale holds Apple iOS Dynamic Type default point sizes matching Myntra AppTextStyle (PRD 11.4).
var TypographyScale = struct {
	LargeTitle  int
	Title1      int
	Title2      int
	Title3      int
	Headline    int
	Body        int
	Callout     int
	Subheadline int
	Footnote    int
	Caption1    int
	Caption2    int
}{
	LargeTitle:  34,
	Title1:      28,
	Title2:      22,
	Title3:      20,
	Headline:    17,
	Body:        17,
	Callout:     16,
	Subheadline: 15,
	Footnote:    13,
	Caption1:    12,
	Caption2:    11,
}

// SuperellipseRadii holds Myntra continuous-curvature corner radius tokens (PRD 11.5).
var SuperellipseRadii = struct {
	XS        int
	SM        int
	MD        int
	LG        int
	XL        int
	ListGroup int
	XXL       int
	Alert     int
}{
	XS:        4,
	SM:        8,
	MD:        16,
	LG:        20,
	XL:        24,
	ListGroup: 26,
	XXL:       28,
	Alert:     34,
}

// SurfaceTokens defines the 4-tier Myntra surface hierarchy plus floating overlay surface (PRD 11.2).
type SurfaceTokens struct {
	Page    string
	Card    string
	Block   string
	Inset   string
	Overlay string
}

// TextTokens defines primary and secondary text colors (PRD 11.3).
type TextTokens struct {
	OnSurface        string
	OnSurfaceVariant string
}

// StatusTokens defines fixed semantic status colors that never vary with accent (PRD 11.3).
// Error (#BA1A1A / #FFB4AB) is strictly reserved ONLY for INTRUSION.
type StatusTokens struct {
	Success            string
	Warning            string
	Error              string
	ErrorContainer     string
	OnErrorContainer   string
	WarningContainer   string
	OnWarningContainer string
}

// Palette bundles surface, accent, text, and status tokens for a specific theme mode.
type Palette struct {
	Mode       ThemeMode
	AccentName AccentName
	Accent     string
	Surfaces   SurfaceTokens
	Text       TextTokens
	Status     StatusTokens
}

// LightPalette returns the canonical PRD 11.2–11.3 light theme palette with Myntra rose accent #B83A73.
func LightPalette() Palette {
	return Palette{
		Mode:       ThemeLight,
		AccentName: AccentRose,
		Accent:     "#B83A73",
		Surfaces: SurfaceTokens{
			Page:    "#F5ECED",
			Card:    "#FFF8F8",
			Block:   "#F5ECED",
			Inset:   "#EAE0E1",
			Overlay: "#FFF8F8", // Light overlay uses card
		},
		Text: TextTokens{
			OnSurface:        "#24191C",
			OnSurfaceVariant: "#564148",
		},
		Status: StatusTokens{
			Success:            "#006E1C",
			Warning:            "#8B5000",
			Error:              "#BA1A1A",
			ErrorContainer:     "#FFDAD6",
			OnErrorContainer:   "#93000A",
			WarningContainer:   "#FFDCC2",
			OnWarningContainer: "#2E1500",
		},
	}
}

// DarkPalette returns the canonical PRD 11.2–11.3 dark theme palette with Myntra rose accent #C84780.
func DarkPalette() Palette {
	return Palette{
		Mode:       ThemeDark,
		AccentName: AccentRose,
		Accent:     "#C84780",
		Surfaces: SurfaceTokens{
			Page:    "#161213",
			Card:    "#292526",
			Block:   "#363132",
			Inset:   "#443F40",
			Overlay: "#363132", // Dark overlay uses block
		},
		Text: TextTokens{
			OnSurface:        "#FFF4F5",
			OnSurfaceVariant: "#DCBFC7",
		},
		Status: StatusTokens{
			Success:            "#78DC77",
			Warning:            "#FFB870",
			Error:              "#FFB4AB",
			ErrorContainer:     "#93000A",
			OnErrorContainer:   "#FFDAD6",
			WarningContainer:   "#693C00",
			OnWarningContainer: "#FFDCC2",
		},
	}
}

// PaletteForMode returns LightPalette or DarkPalette (defaulting to light if unset).
func PaletteForMode(mode ThemeMode) Palette {
	if mode == ThemeDark {
		return DarkPalette()
	}
	return LightPalette()
}

// WithAccent returns a copy of Palette with an allowed optional accent without altering status tokens.
func (p Palette) WithAccent(name AccentName) (Palette, error) {
	if !IsAllowedAccent(string(name)) {
		return p, fmt.Errorf("ui: accent %q is prohibited by PRD 11.3 (red, pink, orange disallowed)", name)
	}
	out := p
	if name == "" {
		name = AccentRose
	}
	out.AccentName = name
	isDark := p.Mode == ThemeDark
	switch name {
	case AccentRose:
		if isDark {
			out.Accent = "#C84780"
		} else {
			out.Accent = "#B83A73"
		}
	case AccentBlue:
		if isDark {
			out.Accent = "#8AB4F8"
		} else {
			out.Accent = "#1B5E9E"
		}
	case AccentPurple:
		if isDark {
			out.Accent = "#CFB4FF"
		} else {
			out.Accent = "#6B46C1"
		}
	case AccentGreen:
		if isDark {
			out.Accent = "#8CD6A0"
		} else {
			out.Accent = "#1E6B43"
		}
	case AccentYellow:
		if isDark {
			out.Accent = "#E6C46A"
		} else {
			out.Accent = "#7A5C00"
		}
	case AccentMonochrome:
		out.Accent = p.Text.OnSurface
	}
	return out, nil
}

// ColorRole identifies semantic color roles used to style risk levels and UI elements (PRD 11.3).
type ColorRole string

const (
	RoleError            ColorRole = "error"
	RoleWarning          ColorRole = "warning"
	RoleSuccess          ColorRole = "success"
	RoleOnSurface        ColorRole = "onSurface"
	RoleOnSurfaceVariant ColorRole = "onSurfaceVariant"
	RoleInset            ColorRole = "inset"
)

// RiskPresentation describes the semantic visual mapping for a core.RiskLevel (PRD 11.3 & 11.6).
type RiskPresentation struct {
	Level          core.RiskLevel
	Label          string
	TerminalSymbol string
	Role           ColorRole
	FullCardError  bool // True strictly ONLY for INTRUSION
	WarningTag     bool // True for CRITICAL (warningContainer small tag)
	ForegroundHex  string
	ContainerHex   string
	OnContainerHex string
}

// RiskPresentationFor maps a RiskLevel to its exact PRD 11.3 color role, hex values, and glyph.
// Error color (#BA1A1A / #FFB4AB) is mapped strictly and exclusively to RiskIntrusion.
func (p Palette) RiskPresentationFor(level core.RiskLevel) RiskPresentation {
	spec := RiskPresentation{
		Level:          level,
		Label:          string(level),
		TerminalSymbol: level.TerminalSymbol(),
	}
	switch level {
	case core.RiskIntrusion:
		spec.Role = RoleError
		spec.FullCardError = true
		spec.ForegroundHex = p.Status.Error
		spec.ContainerHex = p.Status.ErrorContainer
		spec.OnContainerHex = p.Status.OnErrorContainer
	case core.RiskCritical:
		spec.Role = RoleWarning
		spec.WarningTag = true
		spec.ForegroundHex = p.Status.Warning
		spec.ContainerHex = p.Status.WarningContainer
		spec.OnContainerHex = p.Status.OnWarningContainer
	case core.RiskHigh:
		spec.Role = RoleWarning
		spec.ForegroundHex = p.Status.Warning
	case core.RiskPass:
		spec.Role = RoleSuccess
		spec.ForegroundHex = p.Status.Success
	case core.RiskNA:
		spec.Role = RoleOnSurfaceVariant
		spec.ForegroundHex = p.Text.OnSurfaceVariant
		spec.ContainerHex = p.Surfaces.Inset
	default: // MEDIUM, LOW, RECON
		spec.Role = RoleOnSurfaceVariant
		spec.ForegroundHex = p.Text.OnSurfaceVariant
	}
	return spec
}

// OperationalErrorColor returns the color role and hex for operational/collection errors,
// which MUST use warning rather than error per PRD 11.3 ("采集失败等操作错误用 warning").
func (p Palette) OperationalErrorColor() (ColorRole, string) {
	return RoleWarning, p.Status.Warning
}

// ParseHexRGB parses "#RRGGBB" into 8-bit RGB components.
func ParseHexRGB(hexColor string) (r, g, b uint8, ok bool) {
	s := strings.TrimPrefix(strings.TrimSpace(hexColor), "#")
	if len(s) != 6 {
		return 0, 0, 0, false
	}
	rv, err := strconv.ParseUint(s[0:2], 16, 8)
	if err != nil {
		return 0, 0, 0, false
	}
	gv, err := strconv.ParseUint(s[2:4], 16, 8)
	if err != nil {
		return 0, 0, 0, false
	}
	bv, err := strconv.ParseUint(s[4:6], 16, 8)
	if err != nil {
		return 0, 0, 0, false
	}
	return uint8(rv), uint8(gv), uint8(bv), true
}
