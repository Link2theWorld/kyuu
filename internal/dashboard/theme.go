package dashboard

import (
	"embed"
	"fmt"
	"io/fs"
	"net/url"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

//go:embed assets/*.css assets/*.js assets/*.png assets/levels/*.css assets/levels/*.js
var embeddedAssets embed.FS

// EmbeddedStyles returns every embedded style sheet by its path below /assets/.
func EmbeddedStyles() map[string]string { return embeddedFiles("*.css") }

// EmbeddedScripts returns every embedded JavaScript module by its path below /assets/.
func EmbeddedScripts() map[string]string { return embeddedFiles("*.js") }

func embeddedFiles(pattern string) map[string]string {
	out := make(map[string]string)
	for _, dir := range []string{"assets/", "assets/levels/"} {
		files, _ := fs.Glob(embeddedAssets, dir+pattern)
		for _, name := range files {
			if b, err := embeddedAssets.ReadFile(name); err == nil {
				out[strings.TrimPrefix(name, "assets/")] = string(b)
			}
		}
	}
	return out
}

// AllowedAccents returns the exact list of selectable accent names permitted.
// Keep the original query values for saved links. The rose key selects Print.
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

// AllowedAccentStyles returns the four editorial accent presentation styles.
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
		return "", fmt.Errorf("dashboard: accent %q is prohibited", raw)
	}
	return ui.AccentName(cleaned), nil
}

// NormalizeAccentStyle validates and normalizes an editorial accent style (vivid, tinted, soft, monochrome).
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

// FindingDetailURL constructs a full Web Dashboard deep-link URL (/findings/<shortID>) for MinimalDetail chat cards.
func FindingDetailURL(baseURL string, f core.Finding) string {
	shortID := f.ShortID()
	detail := FindingDetailPath(shortID)
	trimmedBase := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if trimmedBase == "" {
		return detail
	}
	return trimmedBase + detail
}
