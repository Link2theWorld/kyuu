package ci

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/exporters"
	"github.com/Link2theWorld/kyuu/internal/k8s"
	"github.com/Link2theWorld/kyuu/internal/nday"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/secrets"
	"github.com/Link2theWorld/kyuu/internal/ui"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
)

const (
	// ModuleID identifies findings emitted by the KYUU pre-merge CI gate.
	ModuleID = "module-ci-gate"

	RuleCIPlaintextSecret         = "ci.plaintext_secret"
	RuleCIVulnerableDependency    = "ci.vulnerable_dependency"
	RuleCIContainerPrivileged     = "ci.container_privileged"
	RuleCIContainerDockerSock     = "ci.container_docker_sock"
	RuleCIContainerRunsAsRoot     = "ci.container_runs_as_root"
	RuleCIContainerSensitiveMount = "ci.container_sensitive_mount"
	RuleCIContainerDangerousCap   = "ci.container_dangerous_cap"
	RuleCIK8sHostNamespace        = "ci.k8s_host_namespace"

	maxCIScanFileBytes = 2 << 20 // 2 MiB per file cap
	maxReportLines     = 10      // lines per list of paths that were not read
)

var errOverSizeLimit = errors.New("over the 2 MB limit")

// GateOptions configures deterministic pre-merge repository inspection.
type GateOptions struct {
	RepoRoot             string
	IntelDir             string
	IntelDB              *nday.IntelDB
	IncludePaths         []string        // Optional repo-relative PR changed files filter; empty scans entire repo
	ExcludePrefixes      []string        // Optional repo-relative path prefixes to skip (e.g. "demo/", "testdata/")
	IncludeTestFiles     bool            // When false (default), skips *_test.go files during secret scanning
	BaselineFingerprints map[string]bool // Optional baseline fingerprints; only newly introduced findings block merge
	FailOnRootContainer  bool            // Fail build when Dockerfile/Compose/K8s container runs as root (UID 0)
	SARIFOutputPath      string          // Optional output path for SARIF v2.1.0 report
	ToolVersion          string          // Tool version recorded in SARIF driver (defaults to "0.2.0")
	Now                  time.Time
}

// DefaultGateOptions returns hardened pre-merge CI gate defaults.
func DefaultGateOptions(repoRoot string) GateOptions {
	return GateOptions{
		RepoRoot:            repoRoot,
		FailOnRootContainer: true,
		ToolVersion:         "0.2.0",
	}
}

// GateResult summarizes the deterministic CI pre-merge gate evaluation.
type GateResult struct {
	Passed             bool                 `json:"passed"`
	ExitCode           int                  `json:"exit_code"`
	FilesScanned       int                  `json:"files_scanned"`
	Findings           []core.Finding       `json:"findings"`
	BlockingFindings   []core.Finding       `json:"blocking_findings"`
	BaselineSuppressed int                  `json:"baseline_suppressed"`
	FailedSources      []core.SourceFailure `json:"failed_sources,omitempty"` // the gate does not pass with any
	Unread             []core.UnreadPart    `json:"unread,omitempty"`         // files checked in part or not at all
	SARIF              *exporters.SARIFLog  `json:"sarif"`
}

// Block sets the findings that block the merge and decides whether the gate passes.
func (r *GateResult) Block(findings []core.Finding) {
	r.BlockingFindings = findings
	r.Passed = len(findings) == 0 && len(r.FailedSources) == 0
	r.ExitCode = 0
	if !r.Passed {
		r.ExitCode = 1
	}
}

// EvaluateGate inspects repository files for newly introduced plaintext long-lived secrets,
// KEV / high-severity dependency vulnerabilities, and privileged / root / docker.sock container
// configurations, producing SARIF v2.1.0 and a deterministic pass/fail exit code. Paths it has no
// access to and missing vulnerability intelligence fail the gate.
func EvaluateGate(ctx context.Context, opts GateOptions) (*GateResult, error) {
	root := strings.TrimSpace(opts.RepoRoot)
	if root == "" {
		root = "."
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("ci: resolve repo root: %w", err)
	}
	info, err := os.Stat(absRoot)
	if err != nil {
		return nil, fmt.Errorf("ci: stat repo root: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("ci: repo root %q is not a directory", absRoot)
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	toolVer := strings.TrimSpace(opts.ToolVersion)
	if toolVer == "" {
		toolVer = "0.2.0"
	}

	intelDB, intelErr := opts.IntelDB, error(nil)
	if intelDB == nil {
		if dir := strings.TrimSpace(opts.IntelDir); dir != "" {
			intelDB, intelErr = nday.LoadIntelDB(dir)
		} else {
			intelDB, intelErr = nday.LoadDefaultIntelDB(nil)
		}
	}

	includeSet := normalizeRelPathSet(opts.IncludePaths, absRoot)
	found, err := collectCandidateFiles(ctx, absRoot, includeSet, opts.ExcludePrefixes)
	if err != nil {
		return nil, err
	}

	res := &GateResult{FailedSources: found.failed, Unread: found.unread}
	notRead := func(relPath, part string) {
		res.Unread = append(res.Unread, core.UnreadPart{TargetID: relPath, Part: part})
	}
	var allNewFindings []core.Finding
	hasDependencies := false

	for _, relPath := range found.files {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		raw, err := readTextFile(filepath.Join(absRoot, filepath.FromSlash(relPath)))
		switch {
		case errors.Is(err, errOverSizeLimit):
			notRead(relPath, err.Error())
			continue
		case errors.Is(err, fs.ErrNotExist): // removed after the directory was listed
			continue
		case err != nil:
			res.FailedSources = append(res.FailedSources, pathFailure(relPath, err))
			continue
		case len(raw) == 0:
			continue
		}
		res.FilesScanned++

		var fileFindings []core.Finding
		if opts.IncludeTestFiles || !isGoTestFilename(relPath) {
			fileFindings = append(fileFindings, evaluateFileSecrets(relPath, raw, now)...)
		}
		deps, err := parseFileDependencies(absRoot, relPath, raw)
		if err != nil {
			notRead(relPath, "dependencies: "+err.Error())
		}
		hasDependencies = hasDependencies || len(deps) > 0
		vulnerable, unknown := evaluateDependencies(relPath, raw, deps, intelDB, now)
		if n := len(unknown) - 5; n > 0 {
			unknown = append(unknown[:5], fmt.Sprintf("+%d", n))
		}
		if len(unknown) > 0 {
			notRead(relPath, "dependencies: version unknown ("+strings.Join(unknown, ", ")+")")
		}
		fileFindings = append(fileFindings, vulnerable...)
		containers, err := evaluateFileContainers(relPath, raw, opts.FailOnRootContainer, now)
		if err != nil {
			notRead(relPath, "container rules: "+yamlErrorText(err))
		}
		fileFindings = append(fileFindings, containers...)

		for _, f := range fileFindings {
			f.EnsureFingerprint("")
			if opts.BaselineFingerprints != nil && opts.BaselineFingerprints[f.Fingerprint] {
				res.BaselineSuppressed++
				continue
			}
			allNewFindings = append(allNewFindings, f)
		}
	}
	if hasDependencies {
		if intelErr != nil {
			res.FailedSources = append(res.FailedSources, core.NewSourceFailure(core.SourceKindIntel, "", "", intelErr))
		}
		res.FailedSources = append(res.FailedSources, intelDB.FailedFeeds()...)
	}
	if res.FilesScanned == 0 && len(res.FailedSources) == 0 && len(includeSet) == 0 {
		res.FailedSources = append(res.FailedSources, core.NewSourceFailure(core.SourceKindPath, absRoot, "", errors.New("no files to check")))
	}
	slices.SortStableFunc(res.FailedSources, func(a, b core.SourceFailure) int { return strings.Compare(a.Label(), b.Label()) })
	slices.SortStableFunc(res.Unread, func(a, b core.UnreadPart) int { return strings.Compare(a.TargetID, b.TargetID) })

	res.Findings = core.RankFindings(allNewFindings)
	var blocking []core.Finding
	for _, f := range res.Findings {
		if isBlockingCIFinding(f) {
			blocking = append(blocking, f)
		}
	}
	res.Block(blocking)

	var failed, unread []string
	for _, f := range res.FailedSources {
		failed = append(failed, f.Label()+": "+f.Error)
	}
	for _, u := range res.Unread {
		unread = append(unread, u.TargetID+": "+u.Part)
	}
	sarifOpts := []exporters.SARIFOption{
		exporters.WithSARIFRepoRoot(absRoot),
		exporters.WithSARIFToolVersion(toolVer),
		exporters.WithSARIFNotRead(failed, unread),
	}
	res.SARIF = exporters.BuildSARIF(res.Findings, sarifOpts...)
	if strings.TrimSpace(opts.SARIFOutputPath) != "" {
		if err := exporters.ExportSARIFFile(opts.SARIFOutputPath, res.Findings, sarifOpts...); err != nil {
			return nil, fmt.Errorf("ci: write sarif output: %w", err)
		}
	}
	return res, nil
}

func isBlockingCIFinding(f core.Finding) bool {
	if f.RuleID == RuleCIPlaintextSecret {
		return true
	}
	if f.IsKEV() {
		return true
	}
	switch f.Severity {
	case core.RiskIntrusion, core.RiskCritical, core.RiskHigh:
		return true
	default:
		return false
	}
}

// RenderTerminalReport writes a restrained terminal summary of the CI gate run.
// Respects NO_COLOR and non-TTY streams automatically when mode == ui.ColorModeAuto.
func RenderTerminalReport(w io.Writer, res *GateResult, mode ui.ColorMode) string {
	if mode == ui.ColorModeAuto {
		mode = ui.DetectColorMode(w)
	}
	palette := ui.LightPalette()
	styler := ui.NewStyler(mode, palette)

	var b strings.Builder
	header := fmt.Sprintf("KYUU CI gate · %d files", res.FilesScanned)
	if res.BaselineSuppressed > 0 {
		header += fmt.Sprintf(" · %d baseline suppressed", res.BaselineSuppressed)
	}
	b.WriteString(" " + styler.Primary(ui.SanitizeCopy(header)) + "\n")

	switch {
	case len(res.BlockingFindings) > 0:
		b.WriteString(styler.Warning(fmt.Sprintf(" Gate blocked · %d actionable", len(res.BlockingFindings))) + "\n")
	case len(res.FailedSources) > 0:
		b.WriteString(styler.Warning(fmt.Sprintf(" Gate incomplete · sources failed %d", len(res.FailedSources))) + "\n")
	case res.FilesScanned == 0:
		b.WriteString(" No changed files to check\n")
	default:
		status := "No blocking findings"
		if len(res.Unread) > 0 {
			status += " in what was checked"
		}
		fmt.Fprintf(&b, " %s %s  %s\n",
			styler.Success(core.RiskPass.TerminalSymbol()),
			styler.RiskLabel(core.RiskPass, string(core.RiskPass)),
			status,
		)
	}
	renderer := ui.NewRenderer(ui.Options{ColorMode: mode, Palette: &palette})
	failed, moreFailed := firstLines(res.FailedSources)
	unread, moreUnread := firstLines(res.Unread)
	b.WriteString(renderer.RenderSourceFailures(failed) + moreFailed + renderer.RenderUnread(unread) + moreUnread)
	if !res.Passed && len(res.Findings) > 0 {
		b.WriteString("\n")
	}

	for _, f := range res.Findings {
		sym := f.Severity.TerminalSymbol()
		sevLabel := styler.RiskLabel(f.Severity, fmt.Sprintf("%-8s", string(f.Severity)))
		styledSym := styler.RiskLabel(f.Severity, sym)
		title := ui.TruncateTitle(f.Title, ui.MaxFindingTitleRunes)
		loc := ui.SanitizeCopy(f.Asset.Location)
		if line, ok := f.Evidence["line"].(int); ok && line > 0 && !strings.Contains(loc, ":") {
			loc = fmt.Sprintf("%s:%d", loc, line)
		}
		fmt.Fprintf(&b, " %s %s  %-44s %s\n", styledSym, sevLabel, title, styler.Secondary(loc))
		if !f.Remediation.Empty() {
			if tpl := ui.SanitizeCopy(f.Remediation.TemplateID); tpl != "" {
				fmt.Fprintf(&b, "   %s\n", styler.Secondary("Fix · "+tpl))
			}
			for _, l := range ui.PlanLines(f.Remediation) {
				fmt.Fprintf(&b, "     %s\n", l.Text)
			}
		}
	}

	out := b.String()
	if w != nil {
		_, _ = io.WriteString(w, out)
	}
	return out
}

// firstLines returns the items a report lists and a line with the number of the others.
func firstLines[T any](items []T) ([]T, string) {
	if len(items) <= maxReportLines {
		return items, ""
	}
	return items[:maxReportLines], fmt.Sprintf(" %d more\n", len(items)-maxReportLines)
}

var sourceDeclPrefixPattern = regexp.MustCompile(`^(\s*)(?:const|var|let)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]+)?=\s*(.+)$`)
var goShortDeclPattern = regexp.MustCompile(`^(\s*[A-Za-z_][A-Za-z0-9_]*)\s*:=\s*(.+)$`)

func normalizeSourceLinesForSecretScan(relPath string, lines []string) []byte {
	if !isProgrammingSourceFile(relPath) {
		return []byte(strings.Join(lines, "\n"))
	}
	norm := make([]string, len(lines))
	for i, l := range lines {
		if m := sourceDeclPrefixPattern.FindStringSubmatch(l); len(m) == 4 {
			norm[i] = m[1] + m[2] + " = " + m[3]
			continue
		}
		if m := goShortDeclPattern.FindStringSubmatch(l); len(m) == 3 {
			norm[i] = m[1] + " = " + m[2]
			continue
		}
		norm[i] = l
	}
	return []byte(strings.Join(norm, "\n"))
}

func evaluateFileSecrets(relPath string, raw []byte, now time.Time) []core.Finding {
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	scanBuf := normalizeSourceLinesForSecretScan(relPath, lines)
	hits := secrets.ScanContent(relPath, core.AssetScopeRepo, scanBuf, 0)
	if len(hits) == 0 {
		return nil
	}
	var out []core.Finding
	base := filepath.Base(relPath)
	file := newSecretFile(relPath, string(raw), lines)

	for _, h := range hits {
		if file.holdsNoSecret(h) || isFalsePositiveCISecretHit(relPath, lines, h) {
			continue
		}
		sev := severityForSecretKind(h.SecretKind)
		title := ui.TruncateTitle(fmt.Sprintf("Plaintext %s %s · %s", strings.ReplaceAll(h.SecretKind, "_", " "), h.KeyName, base), 72)
		assetID := fmt.Sprintf("repo:%s:%d", relPath, h.Line)
		f := core.Finding{
			RuleID:   RuleCIPlaintextSecret,
			Module:   ModuleID,
			Title:    title,
			Severity: sev,
			Impact:   core.ImpactDataExposure,
			Asset: core.Asset{
				Type:     "file",
				ID:       assetID,
				Name:     base,
				Location: relPath,
				Scope:    core.AssetScopeRepo,
			},
			Reachability: core.Reachability{Level: core.ReachUnknown},
			Explanation:  fmt.Sprintf("Plaintext %s detected in %s line %d", strings.ReplaceAll(h.SecretKind, "_", " "), relPath, h.Line),
			Status:       core.StatusNew,
			FirstSeenAt:  now,
			LastSeenAt:   now,
		}
		f.SetEvidence(map[string]any{
			"path":            relPath,
			"file":            relPath,
			"line":            h.Line,
			"secret_kind":     h.SecretKind,
			"key_name":        h.KeyName,
			"secret_key_name": h.KeyName,
			"secret_sha256":   h.ValueSHA256,
		})
		f.Remediation = remediation.Plan(nil, f)
		f.EnsureFingerprint(fmt.Sprintf("%s:%d:%s:%s", relPath, h.Line, h.KeyName, h.ValueSHA256))
		out = append(out, f)
	}
	return out
}

func isHighConfidencePatternSecretKind(kind string) bool {
	switch kind {
	case secrets.KindPEMPrivateKey,
		secrets.KindDatabaseConnectionURI,
		secrets.KindAWSAccessKey,
		secrets.KindGitHubToken,
		secrets.KindSlackToken,
		secrets.KindStripeAPIKey,
		secrets.KindAIAPIKey:
		return true
	default:
		return false
	}
}

func isFalsePositiveCISecretHit(relPath string, lines []string, h secrets.SecretHit) bool {
	if isHighConfidencePatternSecretKind(h.SecretKind) {
		return false
	}

	rawKey := strings.TrimSpace(h.KeyName)
	lowerKey := strings.ToLower(rawKey)

	// 1. Sudo NOPASSWD flags, /etc/passwd record lists, and schema/enum/rule metadata identifiers are not secret values.
	if strings.Contains(lowerKey, "nopasswd") ||
		strings.HasPrefix(lowerKey, "passwdentries") ||
		strings.HasPrefix(lowerKey, "passwd_") ||
		lowerKey == "passwd" {
		return true
	}
	for _, pfx := range []string{"kind", "rule", "template", "fact", "err", "mutation", "action"} {
		if rest, ok := strings.CutPrefix(lowerKey, pfx); ok && rest != "" && (rest[0] == '_' || rawKey[len(pfx)] != rest[0]) {
			return true
		}
	}
	for _, sfx := range []string{
		"_vault_ref", "vaultref", "_type", "_kind", "_hash", "_sha256",
		"_fingerprint", "_path", "_file", "_dir", "_count", "_enabled", "_age_days",
	} {
		if strings.HasSuffix(lowerKey, sfx) {
			return true
		}
	}

	// 2. In programming language source files, heuristic key-value hits must assign a quoted string literal
	// rather than a variable reference, function call, struct expression, or boolean literal.
	if isProgrammingSourceFile(relPath) && h.Line >= 1 && h.Line <= len(lines) {
		rhs, ok := extractSourceAssignmentRHS(lines[h.Line-1])
		if !ok {
			return true
		}
		unquoted, isQuoted := unquoteLiteral(rhs)
		if !isQuoted {
			return true
		}
		trimmedVal := strings.TrimSpace(unquoted)
		if trimmedVal == "" || strings.HasPrefix(trimmedVal, "$") || strings.HasPrefix(trimmedVal, "{{") {
			return true
		}
	}
	return false
}

func isProgrammingSourceFile(relPath string) bool {
	switch strings.ToLower(filepath.Ext(relPath)) {
	case ".go", ".py", ".js", ".ts", ".tsx", ".jsx", ".rb", ".java", ".rs", ".php", ".cs":
		return true
	default:
		return false
	}
}

func extractSourceAssignmentRHS(rawLine string) (string, bool) {
	line := stripTrailingCodeComment(rawLine)
	for _, op := range []string{":=", "=", ":"} {
		if idx := strings.Index(line, op); idx >= 0 {
			// Skip comparison operators ==, !=, <=, >=
			if op == "=" {
				if idx > 0 && (line[idx-1] == '!' || line[idx-1] == '<' || line[idx-1] == '>' || line[idx-1] == '=') {
					continue
				}
				if idx+1 < len(line) && line[idx+1] == '=' {
					continue
				}
			}
			rhs := strings.TrimSpace(line[idx+len(op):])
			rhs = strings.TrimRight(rhs, ",; ")
			rhs = strings.TrimSpace(rhs)
			return rhs, rhs != ""
		}
	}
	return "", false
}

func stripTrailingCodeComment(line string) string {
	var inQuote rune
	escaped := false
	runes := []rune(line)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuote != 0 {
			if r == '\\' && inQuote != '`' {
				escaped = true
				continue
			}
			if r == inQuote {
				inQuote = 0
			}
			continue
		}
		if r == '"' || r == '\'' || r == '`' {
			inQuote = r
			continue
		}
		if r == '/' && i+1 < len(runes) && runes[i+1] == '/' {
			return string(runes[:i])
		}
	}
	return line
}

func unquoteLiteral(rhs string) (string, bool) {
	if len(rhs) < 2 {
		return "", false
	}
	first := rhs[0]
	last := rhs[len(rhs)-1]
	if (first == '"' && last == '"') || (first == '\'' && last == '\'') || (first == '`' && last == '`') {
		return rhs[1 : len(rhs)-1], true
	}
	return "", false
}

func severityForSecretKind(kind string) core.RiskLevel {
	switch kind {
	case secrets.KindAWSAccessKey, secrets.KindAWSSecretKey, secrets.KindPEMPrivateKey, secrets.KindGitHubToken, secrets.KindStripeAPIKey:
		return core.RiskCritical
	default:
		return core.RiskHigh
	}
}

// parseFileDependencies lists the packages of a dependency manifest, and nothing for other files.
func parseFileDependencies(root, relPath string, raw []byte) ([]collectors.DependencyEntry, error) {
	base := strings.ToLower(filepath.Base(relPath))
	switch {
	case base == "package.json" && !json.Valid(raw):
		return nil, errors.New("not valid JSON")
	case isDockerfileName(base):
		return collectors.ParseDockerfile(relPath, string(raw)), nil
	}
	return collectors.Dependencies(root, filepath.Join(root, filepath.FromSlash(relPath)), relPath, string(raw)), nil
}

// evaluateDependencies returns the findings about deps, and the packages whose version nobody can tell. One that the
// manifest allows counts like the one in use: the next installation can bring it.
func evaluateDependencies(relPath string, raw []byte, deps []collectors.DependencyEntry, intelDB *nday.IntelDB, now time.Time) (out []core.Finding, unknown []string) {
	if intelDB == nil {
		return nil, nil
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")

	for _, dep := range deps {
		label := dep.Package + " " + dep.Version
		if dep.Version == "" {
			if dep.Version = dep.Allowed(); dep.Version == "" {
				unknown = append(unknown, dep.Package)
				continue
			}
			if label = dep.Spec; dep.Ecosystem == "npm" { // the lines of requirements.txt begin with the name
				label = dep.Package + " " + dep.Spec
			}
		}
		pkg := nday.Package{Ecosystem: dep.Ecosystem, Name: dep.Package, Version: dep.Version}
		vi, ids, open := intelDB.DependencyHoles(pkg)
		if len(ids) == 0 && strings.EqualFold(dep.Ecosystem, "Docker") && strings.Contains(dep.Package, "/") {
			pkg.Name = filepath.Base(dep.Package)
			vi, ids, open = intelDB.DependencyHoles(pkg)
		}
		if len(ids) == 0 {
			continue
		}
		cveLabel := firstNonEmptyStr(vi.CVE, vi.ID)
		others := ""
		if len(ids) > 1 {
			others = fmt.Sprintf(" +%d", len(ids)-1)
		}
		f := core.Finding{
			RuleID:   RuleCIVulnerableDependency,
			Module:   ModuleID,
			Title:    ui.TruncateTitle(fmt.Sprintf("%s · %s%s", label, cveLabel, others), 72),
			Severity: severityForVuln(vi),
			Impact:   vi.Impact,
			Asset: core.Asset{
				Type:     "dependency",
				ID:       fmt.Sprintf("repo:%s:%s", relPath, dep.Package),
				Name:     dep.Package,
				Location: relPath,
				Scope:    core.AssetScopeRepo,
			},
			Reachability: core.Reachability{Level: core.ReachUnknown},
			Vuln:         &vi,
			Explanation:  fmt.Sprintf("Dependency %s in %s matches %s", label, relPath, strings.Join(ids, ", ")),
			Status:       core.StatusNew,
			FirstSeenAt:  now,
			LastSeenAt:   now,
		}
		ev := dep.Installation()
		maps.Copy(ev, map[string]any{
			"manifest_path":     relPath,
			"line":              findLineContaining(lines, dep.Package),
			"ecosystem":         dep.Ecosystem,
			"package":           dep.Package,
			"installed_version": dep.Version,
			"fixed_version":     vi.FixedVersion,
			"cve":               cveLabel,
			"osv_id":            vi.ID,
			"holes":             ids,
			"kev":               vi.KEV,
		})
		if len(open) > 0 {
			ev["open_holes"] = open
		}
		f.SetEvidence(ev)
		if dep.Ecosystem != "Docker" {
			f.Remediation = remediation.InRepository(f)
		}
		f.EnsureFingerprint(fmt.Sprintf("%s:%s:%s:%s", relPath, dep.Package, dep.Version, cveLabel))
		out = append(out, f)
	}
	return out, unknown
}

func severityForVuln(v core.VulnIntel) core.RiskLevel {
	if v.KEV || v.CVSS >= 9.0 || nday.IsMalicious(v) {
		return core.RiskCritical
	}
	if v.CVSS >= 7.0 || v.Impact == core.ImpactRootOrEscape || v.Impact == core.ImpactDataExposure {
		return core.RiskHigh
	}
	if v.CVSS >= 4.0 {
		return core.RiskMedium
	}
	return core.RiskLow
}

// evaluateFileContainers checks a Compose file, Dockerfile, or Kubernetes manifest. With an error it
// returns the findings of the part it could parse.
func evaluateFileContainers(relPath string, raw []byte, failOnRoot bool, now time.Time) ([]core.Finding, error) {
	base := strings.ToLower(filepath.Base(relPath))
	content := string(raw)

	if secrets.IsComposeFilename(base) {
		return evaluateComposeContainerRules(relPath, content, failOnRoot, now)
	}
	if isDockerfileName(base) {
		return evaluateDockerfileRules(relPath, content, failOnRoot, now), nil
	}
	if (strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")) && strings.Contains(content, "apiVersion") {
		return evaluateKubernetesManifestRules(relPath, content, failOnRoot, now)
	}
	return nil, nil
}

var yamlErrorLine = regexp.MustCompile(`\bline \d+`)

// yamlErrorText says where a YAML file is broken without quoting its content.
func yamlErrorText(err error) string {
	if line := yamlErrorLine.FindString(err.Error()); line != "" {
		return line + " not valid"
	}
	return "not valid YAML"
}

func evaluateComposeContainerRules(relPath, content string, failOnRoot bool, now time.Time) ([]core.Finding, error) {
	entries, parseErr := collectors.ParseComposeFile(relPath, content)
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	var out []core.Finding
	for _, e := range entries {
		c := containerPlace{
			file: relPath, lines: lines, name: e.Name, line: findLineContaining(lines, e.Name), privilegedLine: e.PrivilegedLine,
			evidence: map[string]any{"service": e.Name}, capability: "cap_add: ", mount: "volumes: %s:…", now: now,
		}
		out = append(out, c.rights(remediation.HostContainer{
			Name: e.Name, Image: e.Image, Privileged: e.Privileged, Root: e.RunningAsRoot, Caps: e.DangerousCaps, Mounts: e.SensitiveHostMounts, ReadOnly: e.ReadOnlyMounts,
		})...)
		if failOnRoot && e.RunningAsRoot && !e.Privileged && (e.User != "" || !e.Built) {
			title := "Container %s runs as root"
			if e.User == "" { // the image may name one
				title = "Container %s allows root execution"
			}
			out = append(out, c.finding(RuleCIContainerRunsAsRoot, core.RiskHigh, fmt.Sprintf(title, e.Name), c.line, "user", e.User,
				remediation.Note("repo_not_root", "file", relPath, "name", e.Name, "options", `user: "65532:65532"`)))
		}
	}
	return out, parseErr
}

// containerPlace is where a container stands in a file of the repository, and what its settings are called there.
type containerPlace struct {
	file                 string
	lines                []string
	name                 string
	line, privilegedLine int
	evidence             map[string]any
	capability, mount    string
	now                  time.Time
}

// rights reports what lets the container take over the server it runs on, by the rule of the audit of a server.
func (p containerPlace) rights(c remediation.HostContainer) []core.Finding {
	if zerotrust.RunsContainers(c) {
		return nil
	}
	var out []core.Finding
	var writable, handedOver, caps []string
	takeOut := func(options string) core.PlanNote {
		return remediation.Note("repo_take_out", "file", p.file, "name", p.name, "options", options)
	}
	for _, g := range c.Grants() {
		switch {
		case g.Kind == remediation.GrantPrivileged:
			out = append(out, p.finding(RuleCIContainerPrivileged, core.RiskCritical, "Privileged container "+p.name, p.privilegedLine, "privileged", true,
				takeOut("privileged: true"), remediation.Note("repo_only_needed")))
		case g.Kind == remediation.GrantCapability:
			caps = append(caps, g.Name)
		case strings.HasSuffix(g.Name, "/docker.sock"), strings.HasSuffix(g.Name, "/podman.sock"):
			out = append(out, p.finding(RuleCIContainerDockerSock, core.RiskCritical, fmt.Sprintf("Container %s mounts %s", p.name, path.Base(g.Name)), p.lineOf(g.Name),
				"docker_sock_mounted", true, remediation.Note("uses_docker", "name", p.name, "path", g.Name)))
		case g.Kind == remediation.GrantSocket, g.Kind == remediation.GrantCluster, g.Name == "/": // to read is enough
			handedOver = append(handedOver, g.Name)
		default:
			writable = append(writable, g.Name)
		}
	}
	if mounts := append(slices.Clone(handedOver), writable...); len(mounts) > 0 {
		var notes []core.PlanNote
		if len(handedOver) > 0 {
			options := make([]string, len(handedOver))
			for i, m := range handedOver {
				options[i] = fmt.Sprintf(p.mount, m)
			}
			notes = append(notes, takeOut(strings.Join(options, ", ")))
		}
		if len(writable) > 0 {
			notes = append(notes, remediation.Note("repo_read_only", "file", p.file, "name", p.name, "paths", strings.Join(writable, ", ")))
		}
		out = append(out, p.finding(RuleCIContainerSensitiveMount, core.RiskHigh, fmt.Sprintf("Container %s can take over the host through %s", p.name, mounts[0]),
			p.lineOf(mounts[0]), "mounts", mounts, notes...))
	}
	if len(caps) > 0 {
		out = append(out, p.finding(RuleCIContainerDangerousCap, core.RiskHigh, "Dangerous capabilities on "+p.name, p.lineOf(caps[0]),
			"capabilities", caps, takeOut(p.capability+strings.Join(caps, ", "))))
	}
	return out
}

// lineOf returns the line of the container that names a directory or a capability.
func (p containerPlace) lineOf(word string) int {
	whole := regexp.MustCompile(`(^|[^A-Za-z0-9_./-])(CAP_)?` + regexp.QuoteMeta(word) + `([^A-Za-z0-9_./-]|$)`)
	for i := p.line; i <= len(p.lines); i++ {
		if whole.MatchString(p.lines[i-1]) {
			return i
		}
	}
	return p.line
}

func (p containerPlace) finding(ruleID string, severity core.RiskLevel, title string, line int, key string, value any, fix ...core.PlanNote) core.Finding {
	evidence := map[string]any{"file": p.file, "line": line, key: value}
	maps.Copy(evidence, p.evidence)
	return newContainerFinding(ruleID, title+" · "+filepath.Base(p.file), severity, p.file, p.name, line, evidence, fix, p.now)
}

func evaluateDockerfileRules(relPath, content string, failOnRoot bool, now time.Time) []core.Finding {
	if !failOnRoot {
		return nil
	}
	type stageInfo struct {
		name      string
		baseImage string
		fromLine  int
		lastUser  string
		userLine  int
	}
	var stages []stageInfo
	args := map[string]string{} // before the first stage, with their defaults
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")

	for idx, rawLine := range lines {
		lineNo := idx + 1
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch strings.ToUpper(fields[0]) {
		case "ARG":
			if name, value, ok := strings.Cut(fields[1], "="); ok && len(stages) == 0 {
				args[name] = strings.Trim(value, `"'`)
			}
		case "FROM":
			i := 1
			for i < len(fields) && strings.HasPrefix(fields[i], "--") {
				i++
			}
			if i < len(fields) {
				stage := stageInfo{
					baseImage: os.Expand(fields[i], func(name string) string {
						name, other, _ := strings.Cut(name, ":-")
						return firstNonEmptyStr(args[name], other, "${"+name+"}")
					}),
					fromLine: lineNo,
				}
				if i+2 < len(fields) && strings.EqualFold(fields[i+1], "AS") {
					stage.name = fields[i+2]
				}
				for _, s := range slices.Backward(stages) {
					if s.name != "" && strings.EqualFold(s.name, stage.baseImage) { // it starts where that one ends
						stage.baseImage, stage.lastUser, stage.userLine = s.baseImage, s.lastUser, s.userLine
						break
					}
				}
				stages = append(stages, stage)
			}
		case "USER":
			if len(stages) > 0 {
				stages[len(stages)-1].lastUser = fields[1]
				stages[len(stages)-1].userLine = lineNo
			}
		}
	}
	if len(stages) == 0 {
		return nil
	}

	finalStage := stages[len(stages)-1]
	baseLower := strings.ToLower(finalStage.baseImage)
	if baseLower == "scratch" {
		return nil
	}

	ordinaryUser := []core.PlanNote{remediation.Note("repo_image_user", "file", relPath, "options", "USER 65532:65532")}
	effectiveUser := strings.TrimSpace(finalStage.lastUser)
	if effectiveUser == "" {
		if !collectors.IsContainerRunningAsRoot("", finalStage.baseImage, false) {
			return nil
		}
		return []core.Finding{
			newContainerFinding(
				RuleCIContainerRunsAsRoot,
				fmt.Sprintf("Dockerfile missing non-root USER · %s", filepath.Base(relPath)),
				core.RiskHigh,
				relPath, "final-stage", finalStage.fromLine,
				map[string]any{"file": relPath, "line": finalStage.fromLine, "base_image": finalStage.baseImage},
				ordinaryUser,
				now,
			),
		}
	}

	uidPart := strings.SplitN(effectiveUser, ":", 2)[0]
	if uidPart == "0" || strings.EqualFold(uidPart, "root") {
		return []core.Finding{
			newContainerFinding(
				RuleCIContainerRunsAsRoot,
				fmt.Sprintf("Dockerfile runs as USER %s · %s", uidPart, filepath.Base(relPath)),
				core.RiskHigh,
				relPath, "final-stage", finalStage.userLine,
				map[string]any{"file": relPath, "line": finalStage.userLine, "user": effectiveUser},
				ordinaryUser,
				now,
			),
		}
	}
	return nil
}

type k8sManifestDoc struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Spec k8sWorkloadSpec `yaml:"spec"`
}

type k8sWorkloadSpec struct {
	// Direct Pod fields
	HostNetwork     bool           `yaml:"hostNetwork"`
	HostPID         bool           `yaml:"hostPID"`
	HostIPC         bool           `yaml:"hostIPC"`
	SecurityContext *k8sPodSecCtx  `yaml:"securityContext"`
	Containers      []k8sContainer `yaml:"containers"`
	InitContainers  []k8sContainer `yaml:"initContainers"`
	Volumes         []k8sVolume    `yaml:"volumes"`
	// Deployment / DaemonSet / StatefulSet / Job template
	Template *k8sPodTemplate `yaml:"template"`
	// CronJob template
	JobTemplate *struct {
		Spec struct {
			Template *k8sPodTemplate `yaml:"template"`
		} `yaml:"spec"`
	} `yaml:"jobTemplate"`
}

type k8sPodTemplate struct {
	Spec k8sWorkloadSpec `yaml:"spec"`
}

type k8sPodSecCtx struct {
	RunAsNonRoot *bool  `yaml:"runAsNonRoot"`
	RunAsUser    *int64 `yaml:"runAsUser"`
}

type k8sContainer struct {
	Name            string              `yaml:"name"`
	Image           string              `yaml:"image"`
	RestartPolicy   string              `yaml:"restartPolicy"`
	SecurityContext *k8sContainerSecCtx `yaml:"securityContext"`
	VolumeMounts    []struct {
		Name     string `yaml:"name"`
		SubPath  string `yaml:"subPath"`
		ReadOnly bool   `yaml:"readOnly"`
	} `yaml:"volumeMounts"`
}

type k8sContainerSecCtx struct {
	Privileged               collectors.YAMLBool `yaml:"privileged"`
	RunAsNonRoot             *bool               `yaml:"runAsNonRoot"`
	RunAsUser                *int64              `yaml:"runAsUser"`
	AllowPrivilegeEscalation *bool               `yaml:"allowPrivilegeEscalation"`
	Capabilities             *struct {
		Add []string `yaml:"add"`
	} `yaml:"capabilities"`
}

type k8sVolume struct {
	Name     string `yaml:"name"`
	HostPath *struct {
		Path string `yaml:"path"`
	} `yaml:"hostPath"`
}

var k8sWorkloadKinds = map[string]bool{
	"pod":         true,
	"deployment":  true,
	"statefulset": true,
	"daemonset":   true,
	"replicaset":  true,
	"job":         true,
	"cronjob":     true,
}

func evaluateKubernetesManifestRules(relPath, content string, failOnRoot bool, now time.Time) ([]core.Finding, error) {
	dec := yaml.NewDecoder(strings.NewReader(content))
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	var out []core.Finding
	var workloadErr error

	for {
		var doc k8sManifestDoc
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		var mismatch *yaml.TypeError
		if err != nil && !errors.As(err, &mismatch) {
			return out, err
		}
		kindLower := strings.ToLower(strings.TrimSpace(doc.Kind))
		if doc.APIVersion == "" || !k8sWorkloadKinds[kindLower] {
			continue
		}
		if workloadErr == nil {
			workloadErr = err
		}

		podSpec := resolveK8sPodSpec(doc.Spec)
		workloadName := firstNonEmptyStr(doc.Metadata.Name, doc.Kind)

		place := containerPlace{
			file: relPath, lines: lines, name: workloadName, line: 1,
			evidence: map[string]any{"workload": workloadName}, capability: "capabilities.add: ", mount: "hostPath: %s", now: now,
		}
		var dirs []string
		measures := false
		for _, ctr := range podSpec.Containers {
			dirs = append(dirs, podSpec.container(ctr).Mounts...)
			measures = measures || k8s.Measures(ctr.Image)
		}
		extends := k8s.ExtendsNodes(doc.Kind, dirs)
		for _, share := range []struct {
			on  bool
			key string
		}{{podSpec.HostPID, "hostPID"}, {podSpec.HostIPC, "hostIPC"}} {
			// With root and nothing else, its programs see those of the server and do not get into them.
			if share.on && !extends && !measures {
				out = append(out, place.finding(RuleCIK8sHostNamespace, core.RiskLow, fmt.Sprintf("K8s %s shares %s with the host", workloadName, share.key),
					place.lineOf(share.key), "shares", share.key, remediation.Note("repo_take_out", "file", relPath, "name", workloadName, "options", share.key+": true")))
			}
		}
		for i, ctr := range slices.Concat(podSpec.InitContainers, podSpec.Containers) {
			place.name = workloadName + ":" + firstNonEmptyStr(ctr.Name, workloadName)
			place.line = findLineContaining(lines, firstNonEmptyStr(ctr.Name, workloadName))
			place.evidence = map[string]any{"workload": workloadName, "container": ctr.Name}
			if i < len(podSpec.InitContainers) && ctr.RestartPolicy != "Always" {
				continue // it ends before the program starts
			}
			c := podSpec.container(ctr)
			if extends {
				c.Privileged, c.Root = false, false // what is left is the socket of the engine
			}
			if ctr.SecurityContext != nil {
				place.privilegedLine = ctr.SecurityContext.Privileged.Line
			}
			out = append(out, place.rights(c)...)
			if failOnRoot && c.Root && !c.Privileged {
				out = append(out, place.finding(RuleCIContainerRunsAsRoot, core.RiskHigh, fmt.Sprintf("K8s container %s allows root execution", place.name), place.line,
					"runs_as_root", true, remediation.Note("repo_not_root", "file", relPath, "name", place.name, "options", "securityContext: {runAsUser: 65532}")))
			}
		}
	}
	return out, workloadErr
}

func resolveK8sPodSpec(spec k8sWorkloadSpec) k8sWorkloadSpec {
	if spec.JobTemplate != nil && spec.JobTemplate.Spec.Template != nil {
		return spec.JobTemplate.Spec.Template.Spec
	}
	if spec.Template != nil {
		return spec.Template.Spec
	}
	return spec
}

// container describes a container of the pod in the words of the audit of a server.
func (spec k8sWorkloadSpec) container(ctr k8sContainer) remediation.HostContainer {
	c := remediation.HostContainer{Name: ctr.Name, Image: ctr.Image, Root: k8sContainerRunsAsRoot(spec.SecurityContext, ctr.SecurityContext, ctr.Image)}
	if sc := ctr.SecurityContext; sc != nil {
		c.Privileged = sc.Privileged.Value
		if sc.Capabilities != nil {
			c.Caps = collectors.FilterDangerousCaps(sc.Capabilities.Add)
		}
	}
	for _, m := range ctr.VolumeMounts {
		for _, v := range spec.Volumes {
			if v.Name != m.Name || v.HostPath == nil {
				continue
			}
			dir := path.Join(v.HostPath.Path, m.SubPath)
			c.Mounts = append(c.Mounts, dir)
			if m.ReadOnly {
				c.ReadOnly = append(c.ReadOnly, dir)
			}
		}
	}
	return c
}

func k8sContainerRunsAsRoot(podSC *k8sPodSecCtx, ctrSC *k8sContainerSecCtx, image string) bool {
	if ctrSC != nil && ctrSC.RunAsUser != nil {
		return *ctrSC.RunAsUser == 0
	}
	if ctrSC != nil && ctrSC.RunAsNonRoot != nil && *ctrSC.RunAsNonRoot {
		return false
	}
	if podSC != nil && podSC.RunAsUser != nil {
		return *podSC.RunAsUser == 0
	}
	if podSC != nil && podSC.RunAsNonRoot != nil && *podSC.RunAsNonRoot {
		return false
	}
	return collectors.IsContainerRunningAsRoot("", image, false)
}

func newContainerFinding(ruleID, title string, sev core.RiskLevel, relPath, component string, line int, ev map[string]any, fix []core.PlanNote, now time.Time) core.Finding {
	if line <= 0 {
		line = 1
	}
	f := core.Finding{
		RuleID:   ruleID,
		Module:   ModuleID,
		Title:    ui.TruncateTitle(title, 72),
		Severity: sev,
		Impact:   core.ImpactRootOrEscape,
		Asset: core.Asset{
			Type:     "container_config",
			ID:       fmt.Sprintf("repo:%s:%s", relPath, component),
			Name:     component,
			Location: relPath,
			Scope:    core.AssetScopeRepo,
		},
		Reachability: core.Reachability{Level: core.ReachUnknown},
		Remediation: core.RemediationPlan{
			TemplateID: remediation.TemplateZT06ContainerLeastPrivilege,
			Before:     fix, // the author of the file makes the change
		},
		Status:      core.StatusNew,
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	f.SetEvidence(ev)
	f.EnsureFingerprint(fmt.Sprintf("%s:%s:%s:%d", ruleID, relPath, component, line))
	return f
}

// candidates are the files of a repository to check and the paths that could not be listed.
type candidates struct {
	files  []string
	failed []core.SourceFailure
	unread []core.UnreadPart // changed files that are not in the repository
}

func collectCandidateFiles(ctx context.Context, absRoot string, includeSet map[string]bool, excludePrefixes []string) (candidates, error) {
	var out candidates
	normExcludes := make([]string, 0, len(excludePrefixes))
	for _, p := range excludePrefixes {
		t := strings.Trim(filepath.ToSlash(strings.TrimSpace(p)), "/")
		if t != "" {
			normExcludes = append(normExcludes, t)
		}
	}

	excluded := func(rel string) bool {
		return slices.ContainsFunc(normExcludes, func(ex string) bool { return isAtOrBelow(rel, ex) })
	}

	err := filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// The scan root is always scanned, whatever its name.
		if path == absRoot {
			return walkErr
		}
		rel, err := filepath.Rel(absRoot, path)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".kyuu", "node_modules", "vendor", ".venv", "dist", "build":
				return filepath.SkipDir
			}
			// A directory with its own .git (file or directory) is a nested repository or
			// linked worktree; skip it as git does.
			if excluded(relSlash) || hasGitEntry(path) {
				return filepath.SkipDir
			}
			if walkErr != nil && !errors.Is(walkErr, fs.ErrNotExist) && hasPathBelow(includeSet, relSlash) {
				out.failed = append(out.failed, pathFailure(relSlash, walkErr))
			}
			return nil
		}
		if !d.Type().IsRegular() || excluded(relSlash) || len(includeSet) > 0 && !includeSet[relSlash] {
			return nil
		}
		out.files = append(out.files, relSlash)
		return nil
	})
	if err != nil {
		return candidates{}, err
	}
	sort.Strings(out.files)

	for _, rel := range slices.Sorted(maps.Keys(includeSet)) {
		if _, err := os.Lstat(filepath.Join(absRoot, filepath.FromSlash(rel))); err != nil && !errors.Is(err, fs.ErrPermission) && !excluded(rel) {
			out.unread = append(out.unread, core.UnreadPart{TargetID: rel, Part: "no such file"})
		}
	}
	return out, nil
}

func isAtOrBelow(rel, dir string) bool {
	return rel == dir || strings.HasPrefix(rel, dir+"/")
}

// hasPathBelow reports whether dir holds one of the changed files. Without a list of changed files
// every directory counts.
func hasPathBelow(changed map[string]bool, dir string) bool {
	if len(changed) == 0 {
		return true
	}
	for rel := range changed {
		if isAtOrBelow(rel, dir) {
			return true
		}
	}
	return false
}

// pathFailure records why a repository path was not read, without repeating the path in the reason.
func pathFailure(rel string, err error) core.SourceFailure {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	return core.NewSourceFailure(core.SourceKindPath, rel, "", err)
}

// hasGitEntry reports whether dir directly contains a .git entry (file or directory).
func hasGitEntry(dir string) bool {
	_, err := os.Lstat(filepath.Join(dir, ".git"))
	return err == nil
}

func normalizeRelPathSet(paths []string, absRoot string) map[string]bool {
	if len(paths) == 0 {
		return nil
	}
	out := make(map[string]bool, len(paths))
	for _, raw := range paths {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		if filepath.IsAbs(p) {
			if rel, err := filepath.Rel(absRoot, p); err == nil {
				p = rel
			}
		}
		out[filepath.ToSlash(filepath.Clean(p))] = true
	}
	return out
}

// readTextFile returns the content of a text file, nothing for a binary one, and errOverSizeLimit for a
// text over maxCIScanFileBytes.
func readTextFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	if head, _ := r.Peek(r.Size()); bytes.IndexByte(head, 0) >= 0 {
		return nil, nil
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxCIScanFileBytes+1))
	if err != nil || bytes.IndexByte(raw, 0) >= 0 {
		return nil, err
	}
	if len(raw) > maxCIScanFileBytes {
		return nil, errOverSizeLimit
	}
	return raw, nil
}

func isDockerfileName(lowerBase string) bool {
	return lowerBase == "dockerfile" ||
		strings.HasPrefix(lowerBase, "dockerfile.") ||
		strings.HasSuffix(lowerBase, ".dockerfile")
}

func isGoTestFilename(relPath string) bool {
	return strings.HasSuffix(strings.ToLower(relPath), "_test.go")
}

func findLineContaining(lines []string, needle string) int {
	n := strings.TrimSpace(needle)
	if n == "" {
		return 1
	}
	for i, l := range lines {
		if strings.Contains(l, n) {
			return i + 1
		}
	}
	return 1
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
