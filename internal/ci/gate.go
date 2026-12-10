package ci

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/exporters"
	"github.com/Link2theWorld/kyuu/internal/nday"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/secrets"
	"github.com/Link2theWorld/kyuu/internal/ui"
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
)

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
	Passed             bool                `json:"passed"`
	ExitCode           int                 `json:"exit_code"`
	FilesScanned       int                 `json:"files_scanned"`
	Findings           []core.Finding      `json:"findings"`
	BlockingFindings   []core.Finding      `json:"blocking_findings"`
	BaselineSuppressed int                 `json:"baseline_suppressed"`
	SARIF              *exporters.SARIFLog `json:"sarif"`
}

// EvaluateGate inspects repository files for newly introduced plaintext long-lived secrets,
// KEV / high-severity dependency vulnerabilities, and privileged / root / docker.sock container
// configurations, producing SARIF v2.1.0 and a deterministic pass/fail exit code.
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

	intelDB := opts.IntelDB
	if intelDB == nil {
		dir := strings.TrimSpace(opts.IntelDir)
		if dir == "" {
			dir = nday.ResolveIntelDir(nil)
		}
		if dir != "" {
			if loaded, loadErr := nday.LoadIntelDB(dir); loadErr == nil {
				intelDB = loaded
			}
		}
	}

	includeSet := normalizeRelPathSet(opts.IncludePaths, absRoot)
	files, err := collectCandidateFiles(ctx, absRoot, includeSet, opts.ExcludePrefixes)
	if err != nil {
		return nil, err
	}

	var allNewFindings []core.Finding
	baselineSuppressed := 0
	filesScanned := 0

	for _, relPath := range files {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		fullPath := filepath.Join(absRoot, filepath.FromSlash(relPath))
		raw, err := readBoundedFile(fullPath, maxCIScanFileBytes)
		if err != nil || len(raw) == 0 || bytes.IndexByte(raw, 0) >= 0 {
			continue
		}
		filesScanned++

		var fileFindings []core.Finding
		if opts.IncludeTestFiles || !isGoTestFilename(relPath) {
			fileFindings = append(fileFindings, evaluateFileSecrets(relPath, raw, now)...)
		}
		fileFindings = append(fileFindings, evaluateFileDependencies(relPath, raw, intelDB, now)...)
		fileFindings = append(fileFindings, evaluateFileContainers(relPath, raw, opts.FailOnRootContainer, now)...)

		for _, f := range fileFindings {
			f.EnsureFingerprint("")
			if opts.BaselineFingerprints != nil && opts.BaselineFingerprints[f.Fingerprint] {
				baselineSuppressed++
				continue
			}
			allNewFindings = append(allNewFindings, f)
		}
	}

	ranked := core.RankFindings(allNewFindings)
	var blocking []core.Finding
	for _, f := range ranked {
		if isBlockingCIFinding(f) {
			blocking = append(blocking, f)
		}
	}

	sarifDoc := exporters.BuildSARIF(
		ranked,
		exporters.WithSARIFRepoRoot(absRoot),
		exporters.WithSARIFToolVersion(toolVer),
	)
	if strings.TrimSpace(opts.SARIFOutputPath) != "" {
		if err := exporters.ExportSARIFFile(
			opts.SARIFOutputPath,
			ranked,
			exporters.WithSARIFRepoRoot(absRoot),
			exporters.WithSARIFToolVersion(toolVer),
		); err != nil {
			return nil, fmt.Errorf("ci: write sarif output: %w", err)
		}
	}

	passed := len(blocking) == 0
	exitCode := 0
	if !passed {
		exitCode = 1
	}

	return &GateResult{
		Passed:             passed,
		ExitCode:           exitCode,
		FilesScanned:       filesScanned,
		Findings:           ranked,
		BlockingFindings:   blocking,
		BaselineSuppressed: baselineSuppressed,
		SARIF:              sarifDoc,
	}, nil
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
	styler := ui.NewStyler(mode, ui.LightPalette())
	if res == nil {
		res = &GateResult{Passed: true, ExitCode: 0}
	}

	var b strings.Builder
	header := fmt.Sprintf("KYUU CI gate · %d files", res.FilesScanned)
	if res.BaselineSuppressed > 0 {
		header += fmt.Sprintf(" · %d baseline suppressed", res.BaselineSuppressed)
	}
	b.WriteString(" " + styler.Primary(ui.SanitizeCopy(header)) + "\n")

	if res.Passed {
		statusLine := fmt.Sprintf(" %s %s  No blocking findings",
			styler.Success(core.RiskPass.TerminalSymbol()),
			styler.RiskLabel(core.RiskPass, string(core.RiskPass)),
		)
		b.WriteString(statusLine + "\n")
	} else {
		summaryLine := fmt.Sprintf(" Gate blocked · %d actionable", len(res.BlockingFindings))
		b.WriteString(styler.Warning(ui.SanitizeCopy(summaryLine)) + "\n\n")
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
		if len(f.Remediation.Commands) > 0 || f.Remediation.TemplateID != "" {
			tpl := ui.SanitizeCopy(f.Remediation.TemplateID)
			if tpl != "" {
				fmt.Fprintf(&b, "   %s\n", styler.Secondary("Fix · "+tpl))
			}
			for _, cmd := range f.Remediation.Commands {
				fmt.Fprintf(&b, "     %s\n", ui.SanitizeCopy(cmd))
			}
		}
	}

	out := b.String()
	if w != nil {
		_, _ = io.WriteString(w, out)
	}
	return out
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

	for _, h := range hits {
		if isFalsePositiveCISecretHit(relPath, lines, h) {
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
			Remediation: core.RemediationPlan{
				TemplateID: remediation.TemplateZT01EnvTokenRotate,
				Commands: []string{
					fmt.Sprintf("Remove plaintext %s from %s and rotate the exposed credential", h.KeyName, relPath),
				},
			},
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		f.SetEvidence(map[string]any{
			"file":            relPath,
			"line":            h.Line,
			"secret_kind":     h.SecretKind,
			"secret_key_name": h.KeyName,
			"secret_sha256":   h.ValueSHA256,
		})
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
		if strings.HasPrefix(rawKey, strings.ToUpper(pfx[:1])+pfx[1:]) || strings.HasPrefix(lowerKey, pfx+"_") {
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
			rhs = strings.TrimRight(rhs, ",")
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

func evaluateFileDependencies(relPath string, raw []byte, intelDB *nday.IntelDB, now time.Time) []core.Finding {
	if intelDB == nil {
		return nil
	}
	base := strings.ToLower(filepath.Base(relPath))
	content := string(raw)

	var deps []collectors.DependencyEntry
	switch {
	case base == "go.mod":
		deps = collectors.ParseGoMod(relPath, content)
	case base == "package.json":
		deps = collectors.ParsePackageJSON(relPath, content)
	case base == "requirements.txt" || (strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt")):
		deps = collectors.ParseRequirementsTxt(relPath, content)
	case isDockerfileName(base):
		deps = collectors.ParseDockerfile(relPath, content)
	default:
		return nil
	}

	var out []core.Finding
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")

	for _, dep := range deps {
		vulns := intelDB.MatchPackage(dep.Ecosystem, dep.Package, "", dep.Version)
		if len(vulns) == 0 && strings.EqualFold(dep.Ecosystem, "Docker") && strings.Contains(dep.Package, "/") {
			vulns = intelDB.MatchPackage(dep.Ecosystem, filepath.Base(dep.Package), "", dep.Version)
		}
		for _, v := range vulns {
			vi := v
			sev := severityForVuln(vi)
			cveLabel := firstNonEmptyStr(vi.CVE, vi.ID)
			lineNo := findLineContaining(lines, dep.Package)
			title := ui.TruncateTitle(fmt.Sprintf("%s %s · %s", dep.Package, dep.Version, cveLabel), 72)

			var cmds []string
			if vi.FixedVersion != "" {
				cmds = []string{upgradeCommandForEcosystem(dep.Ecosystem, dep.Package, vi.FixedVersion, relPath)}
			}
			f := core.Finding{
				RuleID:   RuleCIVulnerableDependency,
				Module:   ModuleID,
				Title:    title,
				Severity: sev,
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
				Explanation:  fmt.Sprintf("Dependency %s %s in %s matches %s", dep.Package, dep.Version, relPath, cveLabel),
				Remediation: core.RemediationPlan{
					TemplateID: remediation.TemplateNDAY02UpgradeDependency,
					Commands:   cmds,
				},
				Status:      core.StatusNew,
				FirstSeenAt: now,
				LastSeenAt:  now,
			}
			f.SetEvidence(map[string]any{
				"manifest_path":     relPath,
				"line":              lineNo,
				"ecosystem":         dep.Ecosystem,
				"package":           dep.Package,
				"installed_version": dep.Version,
				"fixed_version":     vi.FixedVersion,
				"cve":               cveLabel,
				"kev":               vi.KEV,
			})
			f.EnsureFingerprint(fmt.Sprintf("%s:%s:%s:%s", relPath, dep.Package, dep.Version, cveLabel))
			out = append(out, f)
		}
	}
	return out
}

func severityForVuln(v core.VulnIntel) core.RiskLevel {
	if v.KEV || v.CVSS >= 9.0 {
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

func upgradeCommandForEcosystem(eco, pkg, fixedVer, manifestPath string) string {
	switch strings.ToLower(strings.TrimSpace(eco)) {
	case "go":
		v := fixedVer
		if !strings.HasPrefix(v, "v") {
			v = "v" + v
		}
		return fmt.Sprintf("go get %s@%s && go mod tidy", pkg, v)
	case "npm":
		return fmt.Sprintf("npm install %s@%s", pkg, fixedVer)
	case "pypi":
		return fmt.Sprintf("pip install '%s>=%s'", pkg, fixedVer)
	default:
		return fmt.Sprintf("Update %s to %s in %s", pkg, fixedVer, manifestPath)
	}
}

func evaluateFileContainers(relPath string, raw []byte, failOnRoot bool, now time.Time) []core.Finding {
	base := strings.ToLower(filepath.Base(relPath))
	content := string(raw)

	if secrets.IsComposeFilename(base) {
		return evaluateComposeContainerRules(relPath, content, failOnRoot, now)
	}
	if isDockerfileName(base) {
		return evaluateDockerfileRules(relPath, content, failOnRoot, now)
	}
	if strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml") {
		return evaluateKubernetesManifestRules(relPath, content, failOnRoot, now)
	}
	return nil
}

func evaluateComposeContainerRules(relPath, content string, failOnRoot bool, now time.Time) []core.Finding {
	entries := collectors.ParseComposeFile(relPath, content)
	if len(entries) == 0 {
		return nil
	}
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	var out []core.Finding

	for _, e := range entries {
		svcLine := findLineContaining(lines, e.Name)
		if e.Privileged {
			line := findLineContaining(lines, "privileged")
			if line <= 1 {
				line = svcLine
			}
			out = append(out, newContainerFinding(
				RuleCIContainerPrivileged,
				fmt.Sprintf("Privileged container %s · %s", e.Name, filepath.Base(relPath)),
				core.RiskCritical,
				relPath, e.Name, line,
				map[string]any{"file": relPath, "line": line, "service": e.Name, "privileged": true},
				[]string{fmt.Sprintf("Set privileged: false on service %s in %s", e.Name, relPath)},
				now,
			))
		}
		if e.DockerSockMounted {
			line := findLineContaining(lines, "docker.sock")
			if line <= 1 {
				line = svcLine
			}
			out = append(out, newContainerFinding(
				RuleCIContainerDockerSock,
				fmt.Sprintf("Container %s mounts docker.sock · %s", e.Name, filepath.Base(relPath)),
				core.RiskCritical,
				relPath, e.Name, line,
				map[string]any{"file": relPath, "line": line, "service": e.Name, "docker_sock_mounted": true},
				[]string{fmt.Sprintf("Replace direct docker.sock mount on %s with a read-only docker-socket-proxy", e.Name)},
				now,
			))
		}
		var nonSockMounts []string
		for _, m := range e.SensitiveHostMounts {
			if !strings.Contains(m, "docker.sock") {
				nonSockMounts = append(nonSockMounts, m)
			}
		}
		if len(nonSockMounts) > 0 {
			line := findLineContaining(lines, nonSockMounts[0])
			if line <= 1 {
				line = svcLine
			}
			out = append(out, newContainerFinding(
				RuleCIContainerSensitiveMount,
				fmt.Sprintf("Sensitive host path mounted in %s · %s", e.Name, filepath.Base(relPath)),
				core.RiskHigh,
				relPath, e.Name, line,
				map[string]any{"file": relPath, "line": line, "service": e.Name, "mounts": nonSockMounts},
				[]string{fmt.Sprintf("Remove sensitive host bind mounts (%s) from %s", strings.Join(nonSockMounts, ", "), e.Name)},
				now,
			))
		}
		if len(e.DangerousCaps) > 0 {
			line := findLineContaining(lines, e.DangerousCaps[0])
			if line <= 1 {
				line = svcLine
			}
			out = append(out, newContainerFinding(
				RuleCIContainerDangerousCap,
				fmt.Sprintf("Dangerous capabilities on %s · %s", e.Name, filepath.Base(relPath)),
				core.RiskHigh,
				relPath, e.Name, line,
				map[string]any{"file": relPath, "line": line, "service": e.Name, "capabilities": e.DangerousCaps},
				[]string{fmt.Sprintf("Drop %s from cap_add on service %s", strings.Join(e.DangerousCaps, ", "), e.Name)},
				now,
			))
		}
		if failOnRoot && e.RunningAsRoot && !e.Privileged {
			out = append(out, newContainerFinding(
				RuleCIContainerRunsAsRoot,
				fmt.Sprintf("Container %s runs as root · %s", e.Name, filepath.Base(relPath)),
				core.RiskHigh,
				relPath, e.Name, svcLine,
				map[string]any{"file": relPath, "line": svcLine, "service": e.Name, "user": e.User},
				[]string{fmt.Sprintf("Set non-root user (e.g. user: \"65532:65532\") on service %s in %s", e.Name, relPath)},
				now,
			))
		}
	}
	return out
}

func evaluateDockerfileRules(relPath, content string, failOnRoot bool, now time.Time) []core.Finding {
	if !failOnRoot {
		return nil
	}
	type stageInfo struct {
		baseImage string
		fromLine  int
		lastUser  string
		userLine  int
	}
	var stages []stageInfo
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
		case "FROM":
			i := 1
			for i < len(fields) && strings.HasPrefix(fields[i], "--") {
				i++
			}
			if i < len(fields) {
				stages = append(stages, stageInfo{
					baseImage: fields[i],
					fromLine:  lineNo,
				})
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

	effectiveUser := strings.TrimSpace(finalStage.lastUser)
	if effectiveUser == "" {
		if strings.Contains(baseLower, ":nonroot") || strings.Contains(baseLower, "-nonroot") {
			return nil
		}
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
				[]string{fmt.Sprintf("Add USER 65532:65532 to the final runtime stage in %s", relPath)},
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
				[]string{fmt.Sprintf("Replace USER %s with a non-root UID (e.g. USER 65532:65532) in %s", effectiveUser, relPath)},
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
	SecurityContext *k8sContainerSecCtx `yaml:"securityContext"`
}

type k8sContainerSecCtx struct {
	Privileged               *bool  `yaml:"privileged"`
	RunAsNonRoot             *bool  `yaml:"runAsNonRoot"`
	RunAsUser                *int64 `yaml:"runAsUser"`
	AllowPrivilegeEscalation *bool  `yaml:"allowPrivilegeEscalation"`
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

func evaluateKubernetesManifestRules(relPath, content string, failOnRoot bool, now time.Time) []core.Finding {
	dec := yaml.NewDecoder(strings.NewReader(content))
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	var out []core.Finding

	for {
		var doc k8sManifestDoc
		if err := dec.Decode(&doc); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return out
		}
		kindLower := strings.ToLower(strings.TrimSpace(doc.Kind))
		if doc.APIVersion == "" || !k8sWorkloadKinds[kindLower] {
			continue
		}

		podSpec := resolveK8sPodSpec(doc.Spec)
		workloadName := firstNonEmptyStr(doc.Metadata.Name, doc.Kind)

		if podSpec.HostNetwork || podSpec.HostPID || podSpec.HostIPC {
			line := findLineContaining(lines, "host")
			out = append(out, newContainerFinding(
				RuleCIK8sHostNamespace,
				fmt.Sprintf("K8s %s shares host namespace · %s", workloadName, filepath.Base(relPath)),
				core.RiskHigh,
				relPath, workloadName, line,
				map[string]any{
					"file":         relPath,
					"line":         line,
					"workload":     workloadName,
					"host_network": podSpec.HostNetwork,
					"host_pid":     podSpec.HostPID,
					"host_ipc":     podSpec.HostIPC,
				},
				[]string{fmt.Sprintf("Disable hostNetwork/hostPID/hostIPC on %s in %s", workloadName, relPath)},
				now,
			))
		}

		var hostPaths []string
		for _, v := range podSpec.Volumes {
			if v.HostPath != nil && strings.TrimSpace(v.HostPath.Path) != "" {
				hostPaths = append(hostPaths, strings.TrimSpace(v.HostPath.Path))
			}
		}
		dockerSock, sensitive := collectors.ClassifyHostMounts(hostPaths)
		if dockerSock {
			line := findLineContaining(lines, "docker.sock")
			out = append(out, newContainerFinding(
				RuleCIContainerDockerSock,
				fmt.Sprintf("K8s %s mounts docker.sock · %s", workloadName, filepath.Base(relPath)),
				core.RiskCritical,
				relPath, workloadName, line,
				map[string]any{"file": relPath, "line": line, "workload": workloadName, "docker_sock_mounted": true},
				[]string{fmt.Sprintf("Remove hostPath docker.sock volume from %s in %s", workloadName, relPath)},
				now,
			))
		}
		var otherMounts []string
		for _, m := range sensitive {
			if !strings.Contains(m, "docker.sock") {
				otherMounts = append(otherMounts, m)
			}
		}
		if len(otherMounts) > 0 {
			line := findLineContaining(lines, otherMounts[0])
			out = append(out, newContainerFinding(
				RuleCIContainerSensitiveMount,
				fmt.Sprintf("K8s %s mounts sensitive hostPath · %s", workloadName, filepath.Base(relPath)),
				core.RiskHigh,
				relPath, workloadName, line,
				map[string]any{"file": relPath, "line": line, "workload": workloadName, "mounts": otherMounts},
				[]string{fmt.Sprintf("Remove sensitive hostPath mounts (%s) from %s", strings.Join(otherMounts, ", "), workloadName)},
				now,
			))
		}

		allContainers := append([]k8sContainer{}, podSpec.InitContainers...)
		allContainers = append(allContainers, podSpec.Containers...)
		for _, ctr := range allContainers {
			cName := firstNonEmptyStr(ctr.Name, workloadName)
			cLine := findLineContaining(lines, cName)
			sc := ctr.SecurityContext

			isPriv := sc != nil && sc.Privileged != nil && *sc.Privileged
			if isPriv {
				pLine := findLineContaining(lines, "privileged")
				if pLine <= 1 {
					pLine = cLine
				}
				out = append(out, newContainerFinding(
					RuleCIContainerPrivileged,
					fmt.Sprintf("Privileged K8s container %s · %s", cName, filepath.Base(relPath)),
					core.RiskCritical,
					relPath, workloadName+":"+cName, pLine,
					map[string]any{"file": relPath, "line": pLine, "workload": workloadName, "container": cName, "privileged": true},
					[]string{fmt.Sprintf("Set securityContext.privileged: false on container %s in %s", cName, relPath)},
					now,
				))
			}

			if sc != nil && sc.Capabilities != nil {
				caps := collectors.FilterDangerousCaps(sc.Capabilities.Add)
				if len(caps) > 0 {
					out = append(out, newContainerFinding(
						RuleCIContainerDangerousCap,
						fmt.Sprintf("Dangerous capabilities on K8s container %s · %s", cName, filepath.Base(relPath)),
						core.RiskHigh,
						relPath, workloadName+":"+cName, cLine,
						map[string]any{"file": relPath, "line": cLine, "workload": workloadName, "container": cName, "capabilities": caps},
						[]string{fmt.Sprintf("Drop %s from capabilities.add on container %s", strings.Join(caps, ", "), cName)},
						now,
					))
				}
			}

			if failOnRoot && !isPriv && k8sContainerRunsAsRoot(podSpec.SecurityContext, sc, ctr.Image) {
				out = append(out, newContainerFinding(
					RuleCIContainerRunsAsRoot,
					fmt.Sprintf("K8s container %s allows root execution · %s", cName, filepath.Base(relPath)),
					core.RiskHigh,
					relPath, workloadName+":"+cName, cLine,
					map[string]any{"file": relPath, "line": cLine, "workload": workloadName, "container": cName},
					[]string{fmt.Sprintf("Set securityContext.runAsNonRoot: true and runAsUser: 65532 on %s in %s", cName, relPath)},
					now,
				))
			}
		}
	}
	return out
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
	lowerImg := strings.ToLower(strings.TrimSpace(image))
	if strings.Contains(lowerImg, ":nonroot") || strings.Contains(lowerImg, "-nonroot") {
		return false
	}
	return collectors.IsContainerRunningAsRoot("", image, false)
}

func newContainerFinding(ruleID, title string, sev core.RiskLevel, relPath, component string, line int, ev map[string]any, cmds []string, now time.Time) core.Finding {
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
			Commands:   cmds,
		},
		Status:      core.StatusNew,
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	f.SetEvidence(ev)
	f.EnsureFingerprint(fmt.Sprintf("%s:%s:%s:%d", ruleID, relPath, component, line))
	return f
}

func collectCandidateFiles(ctx context.Context, absRoot string, includeSet map[string]bool, excludePrefixes []string) ([]string, error) {
	var relFiles []string
	normExcludes := make([]string, 0, len(excludePrefixes))
	for _, p := range excludePrefixes {
		t := strings.Trim(filepath.ToSlash(strings.TrimSpace(p)), "/")
		if t != "" {
			normExcludes = append(normExcludes, t)
		}
	}

	err := filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		name := d.Name()
		if d.IsDir() {
			// The scan root is always scanned, whatever its name.
			if path == absRoot {
				return nil
			}
			switch name {
			case ".git", ".kyuu", "node_modules", "vendor", ".venv", "dist", "build":
				return filepath.SkipDir
			}
			// A directory with its own .git (file or directory) is a nested repository or
			// linked worktree; skip it as git does.
			if hasGitEntry(path) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(absRoot, path)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		for _, ex := range normExcludes {
			if relSlash == ex || strings.HasPrefix(relSlash, ex+"/") {
				return nil
			}
		}
		if len(includeSet) > 0 && !includeSet[relSlash] {
			return nil
		}
		relFiles = append(relFiles, relSlash)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(relFiles)
	return relFiles, nil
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
		clean := strings.TrimLeft(filepath.ToSlash(filepath.Clean(p)), "./")
		if clean != "" {
			out[clean] = true
		}
	}
	return out
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxBytes {
		return nil, errors.New("file exceeds scan size cap")
	}
	return os.ReadFile(path)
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
