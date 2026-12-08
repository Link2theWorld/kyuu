package ui

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// MaxFindingTitleRunes enforces the <= 72 character factual title limit from PRD Section 11.8.
const MaxFindingTitleRunes = 72

var (
	// ErrExclamationProhibited is returned when copy contains '!'.
	ErrExclamationProhibited = errors.New("ui: exclamation marks are prohibited by PRD 11.9")
	// ErrMarketingClaimProhibited is returned when copy contains "100%" or "guaranteed".
	ErrMarketingClaimProhibited = errors.New("ui: absolute claims ('100%', 'guaranteed') are prohibited by PRD 11.9")
	// ErrDisclaimerProhibited is returned when copy contains defensive AI disclaimer fluff.
	ErrDisclaimerProhibited = errors.New("ui: defensive AI disclaimers are prohibited by PRD 11.9 (use 'AI' badge only)")
	// ErrVerboseNotAssessed is returned when "Not assessed" attaches an explanation or excuse.
	ErrVerboseNotAssessed = errors.New("ui: 'Not assessed' must not attach reasons per PRD 11.9")
)

var (
	reGuaranteed      = regexp.MustCompile(`(?i)\bguaranteed\b`)
	reOneHundredPct   = regexp.MustCompile(`100\s*%`)
	reAIDisclaimer    = regexp.MustCompile(`(?i)(this\s+(?:explanation|summary|brief|content|output)\s+is\s+ai[- ]generated[^.\n]*\.?|ai[- ]generated\s+and\s+may\s+be\s+inaccurate[^.\n]*\.?|may\s+be\s+inaccurate\s+or\s+incomplete[^.\n]*\.?|as\s+an\s+ai(?:\s+language\s+model)?[^.\n]*\.?|generated\s+by\s+(?:an?\s+)?(?:ai|llm|language\s+model)\s+and\s+may[^.\n]*\.?)`)
	reVerboseNotAss   = regexp.MustCompile(`(?i)\bnot\s+assessed\s*(?:—|–|-|:|,|\brequires\b|\bavailable\s+in\b)[^\n]*`)
	reMultiExclaimEnd = regexp.MustCompile(`!+(\s+[A-Z])`)
	reMultiSpaces     = regexp.MustCompile(`[ \t]{2,}`)
)

// ValidateCopy verifies that UI text strictly obeys PRD Section 11.9 wording rules:
// zero '!', zero '100%', zero 'guaranteed', zero AI disclaimer fluff, and zero verbose 'Not assessed — ...'.
func ValidateCopy(text string) error {
	if strings.ContainsRune(text, '!') {
		return fmt.Errorf("%w: found '!' in %q", ErrExclamationProhibited, truncateForErr(text))
	}
	if reOneHundredPct.MatchString(text) {
		return fmt.Errorf("%w: found '100%%' in %q", ErrMarketingClaimProhibited, truncateForErr(text))
	}
	if reGuaranteed.MatchString(text) {
		return fmt.Errorf("%w: found 'guaranteed' in %q", ErrMarketingClaimProhibited, truncateForErr(text))
	}
	if reAIDisclaimer.MatchString(text) {
		return fmt.Errorf("%w: found AI disclaimer in %q", ErrDisclaimerProhibited, truncateForErr(text))
	}
	if reVerboseNotAss.MatchString(text) {
		return fmt.Errorf("%w: found verbose reason attached to Not assessed in %q", ErrVerboseNotAssessed, truncateForErr(text))
	}
	return nil
}

// SanitizeCopy enforces PRD Section 11.9 rules on dynamic prose, titles, and LLM explanations:
// removes AI disclaimer sentences, collapses verbose 'Not assessed — ...' to 'Not assessed',
// removes '100%' and 'guaranteed', and strips exclamation marks cleanly.
func SanitizeCopy(text string) string {
	if text == "" {
		return ""
	}
	out := reAIDisclaimer.ReplaceAllString(text, "")
	out = reVerboseNotAss.ReplaceAllString(out, "Not assessed")
	out = reOneHundredPct.ReplaceAllString(out, "")
	out = reGuaranteed.ReplaceAllString(out, "")

	// Convert mid-paragraph sentence-ending "!!!" before a new capitalized sentence into ".", then strip remaining "!".
	out = reMultiExclaimEnd.ReplaceAllString(out, ".$1")
	out = strings.ReplaceAll(out, "!", "")

	// Normalize horizontal spaces per line while preserving intentional newlines.
	lines := strings.Split(out, "\n")
	cleaned := make([]string, 0, len(lines))
	for _, line := range lines {
		l := reMultiSpaces.ReplaceAllString(line, " ")
		l = strings.TrimSpace(l)
		cleaned = append(cleaned, l)
	}
	res := strings.TrimSpace(strings.Join(cleaned, "\n"))
	return res
}

// TruncateTitle sanitizes copy and ensures a single-line factual title of at most maxRunes characters (<= 72 per PRD 11.8).
func TruncateTitle(title string, maxRunes int) string {
	if maxRunes <= 0 {
		maxRunes = MaxFindingTitleRunes
	}
	single := strings.ReplaceAll(title, "\r\n", " ")
	single = strings.ReplaceAll(single, "\n", " ")
	single = strings.ReplaceAll(single, "\r", " ")
	clean := SanitizeCopy(single)
	if utf8.RuneCountInString(clean) <= maxRunes {
		return clean
	}
	if maxRunes <= 1 {
		runes := []rune(clean)
		return string(runes[:maxRunes])
	}
	runes := []rune(clean)
	trimmed := strings.TrimSpace(string(runes[:maxRunes-1]))
	return trimmed + "…"
}

func truncateForErr(s string) string {
	if len(s) <= 80 {
		return s
	}
	return s[:80] + "..."
}
