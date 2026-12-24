package exporters

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
)

const (
	// SARIFSchemaURI is the official SARIF v2.1.0 JSON schema URI used by GitHub Code Scanning.
	SARIFSchemaURI = "https://json.schemastore.org/sarif-2.1.0.json"
	// SARIFVersion is the fixed SARIF specification version.
	SARIFVersion = "2.1.0"
	// SARIFToolName is the canonical driver name.
	SARIFToolName = "KYUU"
	// DefaultSARIFToolVersion is the default KYUU version recorded in SARIF output.
	DefaultSARIFToolVersion = "0.1.0"
)

// SARIFOption configures optional SARIF export behavior (e.g. tool version or repo root trimming).
type SARIFOption func(*sarifConfig)

type sarifConfig struct {
	toolVersion    string
	informationURI string
	repoRoot       string
	invocations    []SARIFInvocation
}

// WithSARIFToolVersion sets tool.driver.version in the generated SARIF document.
func WithSARIFToolVersion(version string) SARIFOption {
	return func(c *sarifConfig) {
		if strings.TrimSpace(version) != "" {
			c.toolVersion = strings.TrimSpace(version)
		}
	}
}

// WithSARIFRepoRoot strips repoRoot from file locations so artifactLocation.uri is repository-relative.
func WithSARIFRepoRoot(repoRoot string) SARIFOption {
	return func(c *sarifConfig) {
		c.repoRoot = strings.TrimSpace(repoRoot)
	}
}

// WithSARIFNotRead records what the run could not check. A failed source marks the run as unsuccessful;
// a part that was not read is a warning.
func WithSARIFNotRead(failed, unread []string) SARIFOption {
	return func(c *sarifConfig) {
		if len(failed)+len(unread) == 0 {
			return
		}
		inv := SARIFInvocation{ExecutionSuccessful: len(failed) == 0}
		for _, text := range failed {
			inv.ToolExecutionNotifications = append(inv.ToolExecutionNotifications, SARIFNotification{Level: "error", Message: SARIFMessage{Text: text}})
		}
		for _, text := range unread {
			inv.ToolExecutionNotifications = append(inv.ToolExecutionNotifications, SARIFNotification{Level: "warning", Message: SARIFMessage{Text: text}})
		}
		c.invocations = []SARIFInvocation{inv}
	}
}

// SARIFLog represents a root OASIS SARIF v2.1.0 document.
type SARIFLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

// SARIFRun represents a single static analysis run in SARIF v2.1.0.
type SARIFRun struct {
	Tool        SARIFTool         `json:"tool"`
	Invocations []SARIFInvocation `json:"invocations,omitempty"`
	Results     []SARIFResult     `json:"results"`
}

// SARIFInvocation says whether the run checked everything it had to. It is absent when it did.
type SARIFInvocation struct {
	ExecutionSuccessful        bool                `json:"executionSuccessful"`
	ToolExecutionNotifications []SARIFNotification `json:"toolExecutionNotifications"`
}

// SARIFNotification is one thing the run could not check.
type SARIFNotification struct {
	Level   string       `json:"level"`
	Message SARIFMessage `json:"message"`
}

// SARIFTool wraps the analysis tool driver metadata.
type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

// SARIFDriver identifies KYUU and lists deduplicated rule descriptors.
type SARIFDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []SARIFRule `json:"rules"`
}

// SARIFRule describes one KYUU detection rule referenced by SARIF results.
type SARIFRule struct {
	ID                   string                       `json:"id"`
	Name                 string                       `json:"name,omitempty"`
	ShortDescription     SARIFMessage                 `json:"shortDescription"`
	FullDescription      *SARIFMessage                `json:"fullDescription,omitempty"`
	Help                 *SARIFMessage                `json:"help,omitempty"`
	DefaultConfiguration *SARIFReportingConfiguration `json:"defaultConfiguration,omitempty"`
	Properties           map[string]any               `json:"properties,omitempty"`
}

// SARIFReportingConfiguration holds the default SARIF level ("error", "warning", "note", "none").
type SARIFReportingConfiguration struct {
	Level string `json:"level"`
}

// SARIFMessage holds plain-text and optional Markdown message strings.
type SARIFMessage struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

// SARIFResult represents a single repository-scoped finding in SARIF v2.1.0.
type SARIFResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             SARIFMessage      `json:"message"`
	Locations           []SARIFLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

// SARIFLocation locates a finding within a repository file.
type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation `json:"physicalLocation"`
}

// SARIFPhysicalLocation pairs an artifact URI with a source region.
type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
	Region           *SARIFRegion          `json:"region,omitempty"`
}

// SARIFArtifactLocation identifies a repository-relative file URI.
type SARIFArtifactLocation struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

// SARIFRegion specifies the 1-based line number of a finding.
type SARIFRegion struct {
	StartLine int `json:"startLine"`
}

// IsSARIFExportable enforces that ONLY repository-scoped findings
// (finding.Asset.Scope == core.AssetScopeRepo) may be exported to SARIF; all host-layer
// findings (core.AssetScopeHost or unset/unknown scopes) are strictly excluded.
func IsSARIFExportable(f core.Finding) bool {
	return f.Asset.Scope == core.AssetScopeRepo
}

// BuildSARIF builds a SARIF v2.1.0 log containing strictly AssetScopeRepo findings.
func BuildSARIF(findings []core.Finding, opts ...SARIFOption) *SARIFLog {
	cfg := sarifConfig{
		toolVersion: DefaultSARIFToolVersion,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	rules := make([]SARIFRule, 0)
	ruleIndexByID := make(map[string]int)
	results := make([]SARIFResult, 0)

	for _, rawFinding := range findings {
		if !IsSARIFExportable(rawFinding) {
			continue
		}
		clean := sanitizeFindingForExport(rawFinding)
		ruleID := strings.TrimSpace(clean.RuleID)
		if ruleID == "" {
			ruleID = "kyuu.repo_finding"
		}
		level := sarifLevelForRisk(clean.Severity)

		rIdx, exists := ruleIndexByID[ruleID]
		if !exists {
			rIdx = len(rules)
			ruleIndexByID[ruleID] = rIdx
			rules = append(rules, buildSARIFRule(ruleID, clean, level))
		}

		uri, startLine := extractRepoArtifactLocation(clean, cfg.repoRoot)
		msgText := buildSARIFResultMessage(clean)

		props := map[string]any{
			"kyuuSeverity": string(clean.Severity),
			"assetScope":   string(clean.Asset.Scope),
		}
		if clean.Module != "" {
			props["module"] = clean.Module
		}
		if clean.Vuln != nil {
			if cve := firstNonEmptyStr(clean.Vuln.CVE, clean.Vuln.ID); cve != "" {
				props["cve"] = cve
			}
			props["kev"] = clean.Vuln.KEV
			props["epss"] = clean.EPSSScore()
		}

		results = append(results, SARIFResult{
			RuleID:    ruleID,
			RuleIndex: rIdx,
			Level:     level,
			Message:   SARIFMessage{Text: msgText},
			Locations: []SARIFLocation{
				{
					PhysicalLocation: SARIFPhysicalLocation{
						ArtifactLocation: SARIFArtifactLocation{
							URI:       uri,
							URIBaseID: "%SRCROOT%",
						},
						Region: &SARIFRegion{StartLine: startLine},
					},
				},
			},
			PartialFingerprints: map[string]string{
				"primaryLocationLineHash": clean.Fingerprint,
				"kyuuFingerprint/v1":      clean.Fingerprint,
			},
			Properties: props,
		})
	}

	return &SARIFLog{
		Schema:  SARIFSchemaURI,
		Version: SARIFVersion,
		Runs: []SARIFRun{
			{
				Tool: SARIFTool{
					Driver: SARIFDriver{
						Name:           SARIFToolName,
						Version:        cfg.toolVersion,
						InformationURI: cfg.informationURI,
						Rules:          rules,
					},
				},
				Invocations: cfg.invocations,
				Results:     results,
			},
		},
	}
}

// WriteSARIF writes indented SARIF v2.1.0 JSON (strictly repo-scoped findings only) to w.
func WriteSARIF(w io.Writer, findings []core.Finding, opts ...SARIFOption) error {
	doc := BuildSARIF(findings, opts...)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return fmt.Errorf("exporters(sarif): encode sarif: %w", err)
	}
	_, err := w.Write(buf.Bytes())
	return err
}

// ExportSARIFFile atomically writes SARIF v2.1.0 JSON to path.
func ExportSARIFFile(path string, findings []core.Finding, opts ...SARIFOption) error {
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, findings, opts...); err != nil {
		return err
	}
	return writeFileAtomic(path, buf.Bytes(), 0o600)
}

func buildSARIFRule(ruleID string, sample core.Finding, level string) SARIFRule {
	shortText := sample.Title
	if shortText == "" {
		shortText = ruleID
	}
	rule := SARIFRule{
		ID:               ruleID,
		Name:             ruleID,
		ShortDescription: SARIFMessage{Text: shortText},
		DefaultConfiguration: &SARIFReportingConfiguration{
			Level: level,
		},
		Properties: map[string]any{
			"tags":              []string{"security"},
			"security-severity": sarifSecuritySeverityScore(sample),
		},
	}
	if sample.Explanation != "" {
		rule.FullDescription = &SARIFMessage{Text: sample.Explanation}
	}
	if sample.Remediation.TemplateID != "" || len(sample.Remediation.Commands) > 0 {
		var helpParts []string
		if sample.Remediation.TemplateID != "" {
			helpParts = append(helpParts, "Remediation template: "+sample.Remediation.TemplateID)
		}
		if text := planText(sample.Remediation); text != "" {
			helpParts = append(helpParts, text)
		}
		rule.Help = &SARIFMessage{Text: strings.Join(helpParts, "\n")}
	}
	return rule
}

func planText(p core.RemediationPlan) string {
	var lines []string
	parts := p.Parts()
	for _, part := range parts {
		if len(parts) > 1 {
			lines = append(lines, part.Kind.Label()+":")
		}
		for _, n := range part.Notes {
			lines = append(lines, n.Text)
		}
		lines = append(lines, part.Commands...)
	}
	return strings.Join(lines, "\n")
}

func buildSARIFResultMessage(f core.Finding) string {
	base := firstNonEmptyStr(f.Title, f.RuleID, "Repository security finding")
	if f.Explanation != "" && f.Explanation != base {
		base += ". " + f.Explanation
	}
	if f.Remediation.TemplateID != "" {
		base += fmt.Sprintf(" (Fix: %s)", notifiers.CleanCopy(f.Remediation.TemplateID))
	}
	return base
}

func sarifLevelForRisk(level core.RiskLevel) string {
	switch level {
	case core.RiskIntrusion, core.RiskCritical, core.RiskHigh:
		return "error"
	case core.RiskMedium:
		return "warning"
	case core.RiskLow, core.RiskRecon:
		return "note"
	default:
		return "none"
	}
}

func sarifSecuritySeverityScore(f core.Finding) string {
	if cvss := f.CVSSScore(); cvss > 0 {
		return fmt.Sprintf("%.1f", cvss)
	}
	switch f.Severity {
	case core.RiskIntrusion:
		return "9.8"
	case core.RiskCritical:
		return "9.5"
	case core.RiskHigh:
		return "8.0"
	case core.RiskMedium:
		return "5.5"
	case core.RiskLow:
		return "3.0"
	default:
		return "1.0"
	}
}

func extractRepoArtifactLocation(f core.Finding, repoRoot string) (string, int) {
	line := extractEvidenceLine(f.Evidence)
	rawPath := strings.TrimSpace(f.Asset.Location)

	if rawPath == "" {
		for _, key := range []string{"location", "path", "manifest_path", "compose_path", "file"} {
			if s, ok := f.Evidence[key].(string); ok && strings.TrimSpace(s) != "" {
				rawPath = strings.TrimSpace(s)
				break
			}
		}
	}

	if rawPath == "" {
		rawPath, line = parsePathAndLineFromAssetID(f.Asset.ID, line)
	} else {
		trimmedPath, parsedLine := splitTrailingLine(rawPath)
		rawPath = trimmedPath
		if line <= 0 && parsedLine > 0 {
			line = parsedLine
		}
	}

	if line <= 0 {
		_, idLine := parsePathAndLineFromAssetID(f.Asset.ID, 0)
		if idLine > 0 {
			line = idLine
		}
	}
	if line <= 0 {
		line = 1
	}

	uri := normalizeSARIFURI(rawPath, repoRoot)
	return uri, line
}

func extractEvidenceLine(ev map[string]any) int {
	if len(ev) == 0 {
		return 0
	}
	for _, key := range []string{"line", "start_line", "line_number"} {
		val, ok := ev[key]
		if !ok {
			continue
		}
		switch tv := val.(type) {
		case int:
			if tv > 0 {
				return tv
			}
		case int64:
			if tv > 0 {
				return int(tv)
			}
		case float64:
			if tv >= 1 {
				return int(tv)
			}
		case json.Number:
			if n, err := tv.Int64(); err == nil && n > 0 {
				return int(n)
			}
		case string:
			if n, err := strconv.Atoi(strings.TrimSpace(tv)); err == nil && n > 0 {
				return n
			}
		}
	}
	return 0
}

func parsePathAndLineFromAssetID(assetID string, existingLine int) (string, int) {
	raw := strings.TrimSpace(assetID)
	if raw == "" {
		return "", existingLine
	}
	for _, marker := range []string{":repo:", ":compose:", ":file:", ":manifest:"} {
		if idx := strings.Index(raw, marker); idx >= 0 {
			raw = raw[idx+len(marker):]
			break
		}
	}
	pathPart, parsedLine := splitTrailingLine(raw)
	// Only asset IDs carry package/symbol disambiguators such as package.json:semver.
	if idx := strings.LastIndexByte(raw, ':'); parsedLine == 0 && idx > 0 {
		prefix := raw[:idx]
		if strings.Contains(prefix, "/") || strings.Contains(filepath.Base(prefix), ".") {
			pathPart = prefix
		}
	}
	if existingLine <= 0 && parsedLine > 0 {
		existingLine = parsedLine
	}
	return pathPart, existingLine
}

func splitTrailingLine(raw string) (string, int) {
	idx := strings.LastIndex(raw, ":")
	if idx <= 0 {
		return raw, 0
	}
	prefix := raw[:idx]
	suffix := raw[idx+1:]
	if n, err := strconv.Atoi(suffix); err == nil && n > 0 {
		return prefix, n
	}
	return raw, 0
}

func normalizeSARIFURI(rawPath, repoRoot string) string {
	clean := filepath.ToSlash(strings.TrimSpace(rawPath))
	if repoRoot != "" {
		root := strings.TrimRight(filepath.ToSlash(repoRoot), "/")
		if root != "" && strings.HasPrefix(clean, root+"/") {
			clean = strings.TrimPrefix(clean, root+"/")
		}
	}
	clean = strings.TrimLeft(clean, "/")
	if clean == "" {
		return "repository"
	}
	// A colon in the first segment would make a relative URI look like a scheme.
	return strings.ReplaceAll((&url.URL{Path: clean}).EscapedPath(), ":", "%3A")
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".kyuu-export-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
