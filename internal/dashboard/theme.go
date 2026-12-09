package dashboard

import (
	"embed"
	"fmt"
	"net/url"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

//go:embed assets/styles.css assets/app.js
var embeddedAssets embed.FS

// EmbeddedStylesCSS returns the offline Myntra design-system stylesheet embedded in the binary.
func EmbeddedStylesCSS() string {
	b, err := embeddedAssets.ReadFile("assets/styles.css")
	if err != nil {
		return ""
	}
	return string(b)
}

// EmbeddedAppJS returns the offline vanilla JavaScript bundle embedded in the binary.
func EmbeddedAppJS() string {
	b, err := embeddedAssets.ReadFile("assets/app.js")
	if err != nil {
		return ""
	}
	return string(b)
}

// AllowedAccents returns the exact list of selectable accent names permitted by PRD Section 11.3.
// Red, pink, and orange are strictly excluded so status colors remain unambiguous.
func AllowedAccents() []ui.AccentName {
	return []ui.AccentName{
		ui.AccentRose,
		ui.AccentBlue,
		ui.AccentPurple,
		ui.AccentGreen,
		ui.AccentYellow,
		ui.AccentMonochrome,
	}
}

// AllowedAccentStyles returns the four Myntra accent presentation styles from PRD Section 11.3.
func AllowedAccentStyles() []ui.AccentStyle {
	return []ui.AccentStyle{
		ui.AccentStyleVivid,
		ui.AccentStyleTinted,
		ui.AccentStyleSoft,
		ui.AccentStyleMonochrome,
	}
}

// NormalizeAccent validates and normalizes an accent name, rejecting prohibited colors (such as red, pink, orange).
func NormalizeAccent(raw string) (ui.AccentName, error) {
	cleaned := strings.ToLower(strings.TrimSpace(raw))
	if cleaned == "" {
		return ui.AccentRose, nil
	}
	if !ui.IsAllowedAccent(cleaned) {
		return "", fmt.Errorf("dashboard: accent %q is prohibited by PRD 11.3", raw)
	}
	return ui.AccentName(cleaned), nil
}

// NormalizeAccentStyle validates and normalizes a Myntra accent style (vivid, tinted, soft, monochrome).
func NormalizeAccentStyle(raw string) (ui.AccentStyle, error) {
	cleaned := strings.ToLower(strings.TrimSpace(raw))
	if cleaned == "" {
		return ui.AccentStyleVivid, nil
	}
	switch ui.AccentStyle(cleaned) {
	case ui.AccentStyleVivid, ui.AccentStyleTinted, ui.AccentStyleSoft, ui.AccentStyleMonochrome:
		return ui.AccentStyle(cleaned), nil
	default:
		return "", fmt.Errorf("dashboard: unsupported accent style %q", raw)
	}
}

// NormalizeThemeMode normalizes "auto", "light", or "dark" theme preferences.
func NormalizeThemeMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "light":
		return "light"
	case "dark":
		return "dark"
	default:
		return "auto"
	}
}

// FindingDetailPath returns the relative Web Dashboard deep-link path for a finding ID or ShortID.
func FindingDetailPath(id string) string {
	cleaned := strings.TrimSpace(id)
	if cleaned == "" {
		return "/"
	}
	return "/findings/" + url.PathEscape(cleaned)
}

// FindingDetailURL constructs a full Web Dashboard deep-link URL (/findings/<shortID>) for MinimalDetail chat cards (PRD 6.4).
func FindingDetailURL(baseURL string, f core.Finding) string {
	shortID := f.ShortID()
	path := FindingDetailPath(shortID)
	trimmedBase := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if trimmedBase == "" {
		return path
	}
	return trimmedBase + path
}
