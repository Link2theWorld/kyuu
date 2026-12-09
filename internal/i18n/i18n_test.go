package i18n_test

import (
	"testing"

	"github.com/Link2theWorld/kyuu/internal/i18n"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

func TestDefaultEnglishCatalogAndCopyRules(t *testing.T) {
	cat := i18n.Default()
	if cat.Locale() != i18n.LocaleEN {
		t.Fatalf("expected default locale %q, got %q", i18n.LocaleEN, cat.Locale())
	}

	checks := map[string]string{
		i18n.KeyBrandName:              "KYUU",
		i18n.KeyBrandCLI:               "kyuu",
		i18n.KeyBadgeAI:                "AI",
		i18n.KeyStatusNotAssessed:      "Not assessed",
		i18n.KeyStatusUnknown:          "Unknown",
		i18n.KeyStatusFixed:            "Fixed",
		i18n.KeyIntrusionActionIsolate: "Isolate host",
		i18n.KeyIntrusionActionRotate:  "Rotate credentials",
		i18n.KeyIntrusionActionReview:  "Review logins",
		i18n.KeyIntrusionActionBlock:   "Block source",
		i18n.KeyTradeoffShodan:         "Shodan InternetDB · non-commercial · weekly · sends IP",
	}
	for k, want := range checks {
		if got := cat.T(k); got != want {
			t.Errorf("key %q: got %q, want %q", k, got, want)
		}
	}

	if got := cat.T(i18n.KeyHistoryLastLoginUnknown, 12); got != "Last login: unknown · history 12 d" {
		t.Errorf("unexpected history label: %q", got)
	}
	if got := cat.T(i18n.KeyAuditHeaderMany, 3, "2026-12-08"); got != "KYUU · 3 hosts · 2026-12-08" {
		t.Errorf("unexpected audit header: %q", got)
	}

	// Every raw message template in the English catalog must obey PRD 11.9 copy rules.
	for _, key := range cat.Keys() {
		raw := cat.T(key)
		if err := ui.ValidateCopy(raw); err != nil {
			t.Errorf("catalog key %q (%q) violates PRD 11.9: %v", key, raw, err)
		}
	}
}

func TestLocaleFallbackAndSubtagResolution(t *testing.T) {
	if got := i18n.Get("en-US"); got.Locale() != i18n.LocaleEN {
		t.Fatalf("expected en-US to resolve to en, got %q", got.Locale())
	}
	if got := i18n.Get("fr-FR"); got.Locale() != i18n.LocaleEN {
		t.Fatalf("expected unregistered locale to fall back to en, got %q", got.Locale())
	}

	custom := i18n.Register("de", map[string]string{
		i18n.KeyStatusFixed: "Behoben",
	})
	if custom.T(i18n.KeyStatusFixed) != "Behoben" {
		t.Fatalf("expected translated key 'Behoben', got %q", custom.T(i18n.KeyStatusFixed))
	}
	// Missing key in "de" must fall back to English ("Not assessed").
	if custom.T(i18n.KeyStatusNotAssessed) != "Not assessed" {
		t.Fatalf("expected English fallback 'Not assessed', got %q", custom.T(i18n.KeyStatusNotAssessed))
	}
	if i18n.Get("de-DE").T(i18n.KeyStatusFixed) != "Behoben" {
		t.Fatalf("expected primary subtag fallback for de-DE")
	}
}
