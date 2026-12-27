package codecheck

import (
	"encoding/json"
	"errors"
	"strings"
	"unicode"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets"
)

const leftOut = "[KYUU left out a secret here]"

var (
	errOutput = errors.New("its answer could not be read")
	errNoList = errors.New("found no list of dependencies that it knows, such as package-lock.json")
)

// parseGitleaks reads the place and the kind of each key. The fields Match, Secret and Line hold the key when --redact does
// not work, so they are not even decoded.
func parseGitleaks(raw []byte) ([]Finding, error) {
	var hits []struct {
		RuleID, Description, File string
		StartLine                 int
	}
	if err := json.Unmarshal(raw, &hits); err != nil {
		return nil, errOutput
	}
	out := make([]Finding, 0, len(hits))
	for _, h := range hits {
		out = append(out, Finding{Tool: Gitleaks, Rule: clean(h.RuleID, 80), Title: clean(h.Description, 200), File: inFolder(h.File),
			Line: h.StartLine, Severity: string(core.RiskHigh)})
	}
	return out, nil
}

func parseSemgrep(raw []byte) ([]Finding, error) {
	var doc struct {
		Results []struct {
			Rule  string `json:"check_id"`
			Path  string
			Start struct{ Line int }
			Extra struct{ Message, Severity string }
		}
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Results == nil {
		return nil, errOutput
	}
	out := make([]Finding, 0, len(doc.Results))
	for _, h := range doc.Results {
		out = append(out, Finding{Tool: Semgrep, Rule: clean(h.Rule, 80), Title: clean(h.Extra.Message, 200), File: inFolder(h.Path),
			Line: h.Start.Line, Severity: severity(h.Extra.Severity)})
	}
	return out, nil
}

func parseTrivy(raw []byte) ([]Finding, error) {
	type identifier struct{ UID string }
	var doc struct {
		SchemaVersion int
		Results       []struct {
			Target   string
			Packages []struct {
				Identifier identifier
				Locations  []struct{ StartLine int }
			}
			Vulnerabilities []struct {
				VulnerabilityID, PkgName, InstalledVersion, FixedVersion, Title, Severity string
				PkgIdentifier                                                             identifier
			}
		}
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.SchemaVersion == 0 {
		return nil, errOutput
	}
	if len(doc.Results) == 0 { // it looked at nothing, which is not the same as no problems
		return nil, errNoList
	}
	var out []Finding
	for _, res := range doc.Results {
		lines := map[identifier]int{}
		for _, p := range res.Packages {
			if len(p.Locations) > 0 {
				lines[p.Identifier] = p.Locations[0].StartLine
			}
		}
		for _, v := range res.Vulnerabilities {
			title := v.Title
			if title == "" {
				title = v.VulnerabilityID
			}
			out = append(out, Finding{Tool: Trivy, Rule: clean(v.VulnerabilityID, 80), Title: clean(title, 200), File: inFolder(res.Target),
				Line: lines[v.PkgIdentifier], Severity: severity(v.Severity),
				Package: clean(v.PkgName, 120), Installed: clean(v.InstalledVersion, 80), Fixed: clean(v.FixedVersion, 120)})
		}
	}
	return out, nil
}

func severity(s string) string {
	switch s {
	case "CRITICAL", "HIGH", "MEDIUM", "LOW":
		return s
	case "ERROR":
		return string(core.RiskHigh)
	case "INFO":
		return string(core.RiskLow)
	}
	return string(core.RiskMedium) // nobody has rated it, which does not make it harmless
}

func inFolder(path string) string { return clean(strings.TrimPrefix(path, source+"/"), 300) }

// clean makes a text of a tool safe to show. The names of files and packages come from the code, whoever wrote it.
func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '`':
			return '\''
		case unicode.IsSpace(r):
			return ' '
		case unicode.In(r, unicode.Cc, unicode.Cf): // also those that turn the direction of a text around
			return -1
		}
		return r
	}, s)
	if len(secrets.ScanContent("", core.AssetScopeRepo, []byte(s), 0)) > 0 {
		return leftOut
	}
	return core.SanitizeUntrustedText(strings.TrimSpace(s), max)
}
