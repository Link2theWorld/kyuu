package ticketing

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
)

const fingerprintMarkerPrefix = "kyuu-fingerprint:"

// FingerprintMarker returns the deterministic lookup tag embedded into ticket descriptions.
func FingerprintMarker(fingerprint string) string {
	return fingerprintMarkerPrefix + strings.TrimSpace(fingerprint)
}

// RedactSecretsInText strips raw secret patterns (AWS keys, GitHub/Slack/Stripe/AI tokens, PEM keys,
// URI credentials, and password=... assignments) using core.SanitizeEvidence.
func RedactSecretsInText(s string) string {
	if s == "" {
		return ""
	}
	san := core.SanitizeEvidence(map[string]any{"text": s})
	if v, ok := san["text"].(string); ok {
		return v
	}
	return s
}

// SanitizeCommand sanitizes a deterministic remediation command string so raw secrets and multi-line injections cannot leak.
func SanitizeCommand(cmd string) string {
	single := strings.ReplaceAll(strings.ReplaceAll(cmd, "\r", " "), "\n", " ")
	redacted := RedactSecretsInText(strings.TrimSpace(single))
	return notifiers.CleanCopy(redacted)
}

// SanitizeFindingForTicket returns a deep-sanitized copy of f with zero raw secrets, defanged URLs,
// deterministic fingerprint, and PRD 11.9 restrained copy.
func SanitizeFindingForTicket(f core.Finding) core.Finding {
	out := f
	out.EnsureFingerprint("")
	out.Evidence = core.SanitizeEvidence(f.Evidence)
	out.Title = notifiers.CleanCopy(notifiers.DefangURLsInText(RedactSecretsInText(f.Title)))
	out.Explanation = notifiers.CleanCopy(notifiers.DefangURLsInText(RedactSecretsInText(f.Explanation)))
	out.AIExplanation = notifiers.CleanCopy(notifiers.DefangURLsInText(RedactSecretsInText(f.AIExplanation)))
	out.Asset.ID = RedactSecretsInText(f.Asset.ID)
	out.Asset.Name = notifiers.CleanCopy(RedactSecretsInText(f.Asset.Name))
	out.Asset.Host = notifiers.CleanCopy(RedactSecretsInText(f.Asset.Host))
	out.Asset.Location = notifiers.DefangURLsInText(RedactSecretsInText(f.Asset.Location))

	if len(f.AttackPath) > 0 {
		hops := make([]string, len(f.AttackPath))
		for i, h := range f.AttackPath {
			hops[i] = notifiers.CleanCopy(notifiers.DefangURLsInText(RedactSecretsInText(h)))
		}
		out.AttackPath = hops
	}

	if len(f.Remediation.Params) > 0 {
		anyMap := make(map[string]any, len(f.Remediation.Params))
		for k, v := range f.Remediation.Params {
			anyMap[k] = v
		}
		sanMap := core.SanitizeEvidence(anyMap)
		cleanParams := make(map[string]string, len(sanMap))
		for k, v := range sanMap {
			cleanParams[k] = notifiers.CleanCopy(notifiers.DefangURLsInText(fmt.Sprint(v)))
		}
		out.Remediation.Params = cleanParams
	}

	if len(f.Remediation.Commands) > 0 {
		cmds := make([]string, 0, len(f.Remediation.Commands))
		for _, c := range f.Remediation.Commands {
			if sc := SanitizeCommand(c); sc != "" {
				cmds = append(cmds, sc)
			}
		}
		out.Remediation.Commands = cmds
	}
	out.Remediation.TemplateID = notifiers.CleanCopy(RedactSecretsInText(f.Remediation.TemplateID))
	out.Remediation.Notes = notifiers.CleanCopy(notifiers.DefangURLsInText(RedactSecretsInText(f.Remediation.Notes)))
	return out
}

// FormatTicketTitle renders a restrained factual ticket title per PRD Section 11.9.
func FormatTicketTitle(f core.Finding) string {
	clean := SanitizeFindingForTicket(f)
	sev := notifiers.PlainRiskLabel(clean.Severity)
	base := clean.Title
	if base == "" {
		base = notifiers.CleanCopy(clean.RuleID)
	}
	if base == "" {
		base = "Security finding"
	}
	prefix := "[" + sev + "]"
	if strings.HasPrefix(base, prefix) {
		return base
	}
	return prefix + " " + base
}

// FormatTicketMarkdown renders a sanitized Markdown ticket body embedding the finding Fingerprint
// and deterministic remediation commands.
func FormatTicketMarkdown(f core.Finding) string {
	clean := SanitizeFindingForTicket(f)
	var b strings.Builder

	b.WriteString("## Summary\n\n")
	fmt.Fprintf(&b, "- **Severity:** `%s`\n", notifiers.PlainRiskLabel(clean.Severity))
	if clean.RuleID != "" {
		if clean.Module != "" {
			fmt.Fprintf(&b, "- **Rule:** `%s` (`%s`)\n", clean.RuleID, clean.Module)
		} else {
			fmt.Fprintf(&b, "- **Rule:** `%s`\n", clean.RuleID)
		}
	}
	assetLabel := firstNonEmpty(clean.Asset.ID, clean.Asset.Name, "Unknown")
	fmt.Fprintf(&b, "- **Asset:** `%s`", assetLabel)
	if clean.Asset.Host != "" {
		fmt.Fprintf(&b, " · host `%s`", clean.Asset.Host)
	}
	if clean.Asset.Scope != "" {
		fmt.Fprintf(&b, " · scope `%s`", clean.Asset.Scope)
	}
	if clean.Asset.Location != "" {
		fmt.Fprintf(&b, " · `%s`", clean.Asset.Location)
	}
	b.WriteString("\n")

	reachLevel := string(clean.Reachability.Level)
	if reachLevel == "" {
		reachLevel = "unknown"
	}
	fmt.Fprintf(&b, "- **Reachability:** `%s`", reachLevel)
	if clean.Reachability.Verified {
		b.WriteString(" · verified")
	}
	b.WriteString("\n")

	if clean.Vuln != nil {
		vulnID := firstNonEmpty(clean.Vuln.CVE, clean.Vuln.ID)
		if vulnID != "" {
			fmt.Fprintf(&b, "- **Vulnerability:** `%s` · KEV `%t` · EPSS `%.4f` · CVSS `%.1f`",
				vulnID, clean.Vuln.KEV, clean.EPSSScore(), clean.CVSSScore())
			if clean.Vuln.Package != "" {
				fmt.Fprintf(&b, " · package `%s`", RedactSecretsInText(clean.Vuln.Package))
			}
			b.WriteString("\n")
		}
	}
	if clean.HistoryDays != nil && *clean.HistoryDays > 0 && *clean.HistoryDays < 90 {
		fmt.Fprintf(&b, "- **Login history:** Last login: unknown · history %d d\n", *clean.HistoryDays)
	}

	if clean.Explanation != "" || clean.AIExplanation != "" {
		b.WriteString("\n## Explanation\n\n")
		if clean.Explanation != "" {
			b.WriteString(clean.Explanation + "\n")
		}
		if clean.AIExplanation != "" {
			if clean.Explanation != "" {
				b.WriteString("\n")
			}
			b.WriteString("`AI` " + clean.AIExplanation + "\n")
		}
	}

	if len(clean.AttackPath) > 0 {
		b.WriteString("\n## Attack path\n\n")
		for i, hop := range clean.AttackPath {
			fmt.Fprintf(&b, "%d. %s\n", i+1, hop)
		}
	}

	if len(clean.Evidence) > 0 {
		if rawEv, err := marshalIndentedJSON(clean.Evidence); err == nil {
			b.WriteString("\n## Evidence\n\n```json\n")
			b.WriteString(rawEv)
			b.WriteString("\n```\n")
		}
	}

	if clean.Remediation.TemplateID != "" || len(clean.Remediation.Commands) > 0 || clean.Remediation.Notes != "" {
		b.WriteString("\n## Remediation\n\n")
		if clean.Remediation.TemplateID != "" {
			fmt.Fprintf(&b, "Template: `%s`\n\n", clean.Remediation.TemplateID)
		}
		if len(clean.Remediation.Commands) > 0 {
			b.WriteString("```sh\n")
			for _, cmd := range clean.Remediation.Commands {
				b.WriteString(cmd + "\n")
			}
			b.WriteString("```\n")
		}
		if clean.Remediation.Notes != "" {
			b.WriteString("\n" + clean.Remediation.Notes + "\n")
		}
	}

	firstSeen := "Unknown"
	if !clean.FirstSeenAt.IsZero() {
		firstSeen = clean.FirstSeenAt.UTC().Format("2006-01-02")
	}
	fmt.Fprintf(&b, "\n---\nFingerprint: `%s` · Short ID: `%s` · First seen: `%s`\nTag: `%s`\n",
		clean.Fingerprint, clean.ShortID(), firstSeen, FingerprintMarker(clean.Fingerprint))
	return b.String()
}

// KyuuSeverityLabel returns the canonical PRD 11.10 kyuu:<severity> label name.
func KyuuSeverityLabel(level core.RiskLevel) string {
	switch level {
	case core.RiskIntrusion:
		return "kyuu:intrusion"
	case core.RiskCritical:
		return "kyuu:critical"
	case core.RiskHigh:
		return "kyuu:high"
	case core.RiskMedium:
		return "kyuu:medium"
	default:
		return "kyuu:low"
	}
}

func marshalIndentedJSON(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimRight(buf.String(), "\n"), nil
}

func dedupeNonEmpty(items []string) []string {
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, s := range items {
		t := strings.TrimSpace(s)
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
