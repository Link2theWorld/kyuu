package nday

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// Canonical Module 1 and Rule identifiers matching demo/fixtures/manifest.json.
const (
	ModuleName           = "module-1-nday"
	RuleKEVReachableID   = "nday.kev_reachable"
	RuleVulnPackageID    = "nday.vuln_package"
	RuleVulnDependencyID = "nday.vuln_dependency"

	TemplateUpgradePackageID    = "NDAY-01/upgrade-package"
	TemplateUpgradeDependencyID = "NDAY-02/upgrade-dependency"
)

type intelResolver struct {
	mu sync.Mutex
	db *IntelDB
}

func (r *intelResolver) resolve(cfg *core.Config) (*IntelDB, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.db != nil {
		return r.db, nil
	}
	db, err := LoadDefaultIntelDB(cfg)
	if err != nil {
		return nil, err
	}
	r.db = db
	return db, nil
}

// KEVReachableRule (`nday.kev_reachable`) detects reachable packages matching CISA KEV vulnerabilities.
type KEVReachableRule struct {
	resolver *intelResolver
}

// NewKEVReachableRule creates the `nday.kev_reachable` Rule plugin.
func NewKEVReachableRule(db *IntelDB) *KEVReachableRule {
	return &KEVReachableRule{resolver: &intelResolver{db: db}}
}

func (r *KEVReachableRule) ID() string     { return RuleKEVReachableID }
func (r *KEVReachableRule) Module() string { return ModuleName }

func (r *KEVReachableRule) Evaluate(ctx context.Context, eval core.EvalContext) ([]core.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	db, err := r.resolver.resolve(eval.Config)
	if err != nil {
		return nil, err
	}
	return evaluateHostPackages(r.ID(), db, eval, true), nil
}

// VulnPackageRule (`nday.vuln_package`) detects non-KEV (or installed-not-running) vulnerable OS packages,
// suppressing Debian/Ubuntu/Alpine backported security fixes.
type VulnPackageRule struct {
	resolver *intelResolver
}

// NewVulnPackageRule creates the `nday.vuln_package` Rule plugin.
func NewVulnPackageRule(db *IntelDB) *VulnPackageRule {
	return &VulnPackageRule{resolver: &intelResolver{db: db}}
}

func (r *VulnPackageRule) ID() string     { return RuleVulnPackageID }
func (r *VulnPackageRule) Module() string { return ModuleName }

func (r *VulnPackageRule) Evaluate(ctx context.Context, eval core.EvalContext) ([]core.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	db, err := r.resolver.resolve(eval.Config)
	if err != nil {
		return nil, err
	}
	return evaluateHostPackages(r.ID(), db, eval, false), nil
}

// VulnDependencyRule (`nday.vuln_dependency`) detects vulnerable repository dependencies (`AssetScopeRepo`, SARIF-exportable).
type VulnDependencyRule struct {
	resolver *intelResolver
}

// NewVulnDependencyRule creates the `nday.vuln_dependency` Rule plugin.
func NewVulnDependencyRule(db *IntelDB) *VulnDependencyRule {
	return &VulnDependencyRule{resolver: &intelResolver{db: db}}
}

func (r *VulnDependencyRule) ID() string     { return RuleVulnDependencyID }
func (r *VulnDependencyRule) Module() string { return ModuleName }

func (r *VulnDependencyRule) Evaluate(ctx context.Context, eval core.EvalContext) ([]core.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	db, err := r.resolver.resolve(eval.Config)
	if err != nil {
		return nil, err
	}
	return evaluateRepoDependencies(r.ID(), db, eval), nil
}

// RegisterAll registers all Module 1 N-day Rule plugins (`nday.kev_reachable`, `nday.vuln_package`, `nday.vuln_dependency`).
// If db is nil, rules resolve the offline IntelDB lazily from EvalContext.Config or demo/intel.
func RegisterAll(reg *core.Registry, db *IntelDB) error {
	if reg == nil {
		return errors.New("nday: nil registry")
	}
	shared := &intelResolver{db: db}
	rules := []core.Rule{
		&KEVReachableRule{resolver: shared},
		&VulnPackageRule{resolver: shared},
		&VulnDependencyRule{resolver: shared},
	}
	for _, rule := range rules {
		if err := reg.RegisterRule(rule); err != nil {
			return err
		}
	}
	return nil
}

func evaluateHostPackages(ruleID string, db *IntelDB, eval core.EvalContext, wantReachableKEV bool) []core.Finding {
	pkgFacts := eval.FactsOfKind(collectors.FactHostPackage)
	pkgFacts = append(pkgFacts, aiImagePackageFacts(eval, pkgFacts)...)
	pkgFacts = append(pkgFacts, aiServiceVersionPackageFacts(eval, pkgFacts)...)
	if len(pkgFacts) == 0 {
		return nil
	}

	hostEco := make(map[string]string)
	for _, mf := range eval.FactsOfKind(collectors.FactHostMeta) {
		if eco := strings.TrimSpace(strVal(mf.Data["ecosystem"])); eco != "" {
			hostEco[mf.TargetID] = eco
		}
	}

	var out []core.Finding
	for _, pf := range pkgFacts {
		targetID := pf.TargetID
		pkgName := strings.TrimSpace(strVal(pf.Data["name"]))
		pkgSource := strings.TrimSpace(strVal(pf.Data["source"]))
		pkgVer := strings.TrimSpace(strVal(pf.Data["version"]))
		manager := strings.TrimSpace(strVal(pf.Data["manager"]))
		eco := strings.TrimSpace(strVal(pf.Data["ecosystem"]))
		if eco == "" {
			eco = hostEco[targetID]
		}
		if pkgName == "" || pkgVer == "" {
			continue
		}

		vulns := db.MatchPackage(eco, pkgName, pkgSource, pkgVer)
		if len(vulns) == 0 {
			continue
		}

		reach, sock := ClassifyPackageReachability(targetID, pf, eval)

		for _, vuln := range vulns {
			isReachableKEV := vuln.KEV && reach.Level != core.ReachInstalledNotRunning
			if isReachableKEV != wantReachableKEV {
				continue
			}

			vulnCopy := vuln
			sev := ClassifyNdaySeverity(vulnCopy, reach)
			cveLabel := primaryVulnLabel(vulnCopy)
			title := formatPackageFindingTitle(pkgName, pkgVer, cveLabel, isReachableKEV, sock)
			assetID := fmt.Sprintf("%s:pkg:%s", targetID, pkgName)

			ev := map[string]any{
				"host":              targetID,
				"package":           pkgName,
				"installed_version": pkgVer,
				"fixed_version":     vulnCopy.FixedVersion,
				"ecosystem":         eco,
				"manager":           manager,
				"cve":               vulnCopy.CVE,
				"osv_id":            vulnCopy.ID,
				"kev":               vulnCopy.KEV,
				"epss":              vulnCopy.EPSS,
				"cvss":              vulnCopy.CVSS,
				"reachability":      string(reach.Level),
			}
			if sock != nil {
				ev["bind_address"] = sock.BindAddress
				ev["port"] = sock.Port
				ev["proto"] = sock.Proto
				if sock.Process != "" {
					ev["process"] = sock.Process
				}
			}

			f := core.Finding{
				RuleID:   ruleID,
				Module:   ModuleName,
				Title:    title,
				Severity: sev,
				Impact:   vulnCopy.Impact,
				Asset: core.Asset{
					Type:  "package",
					ID:    assetID,
					Name:  pkgName,
					Host:  targetID,
					Scope: core.AssetScopeHost,
				},
				Reachability: reach,
				Vuln:         &vulnCopy,
				AttackPath:   buildPackageAttackPath(targetID, pkgName, pkgVer, vulnCopy, reach, sock),
				Remediation:  buildPackageRemediation(targetID, pkgName, pkgVer, vulnCopy.FixedVersion, manager, eco, cveLabel),
				Explanation:  buildPackageExplanation(targetID, pkgName, pkgVer, vulnCopy, reach, sock),
				Status:       core.StatusNew,
				FirstSeenAt:  eval.Now,
				LastSeenAt:   eval.Now,
			}
			f.SetEvidence(ev)
			f.EnsureFingerprint(fmt.Sprintf("%s@%s:%s", pkgName, pkgVer, cveLabel))
			out = append(out, f)
		}
	}

	return core.RankFindings(out)
}

type pendingDepHit struct {
	targetID     string
	manifestPath string
	ecosystem    string
	pkgName      string
	pkgVer       string
	vuln         core.VulnIntel
	reach        core.Reachability
}

func evaluateRepoDependencies(ruleID string, db *IntelDB, eval core.EvalContext) []core.Finding {
	depFacts := eval.FactsOfKind(collectors.FactRepoDependency)
	if len(depFacts) == 0 {
		return nil
	}

	var hits []pendingDepHit
	hitsPerManifest := make(map[string]int)

	for _, df := range depFacts {
		targetID := df.TargetID
		manifestPath := strings.TrimSpace(strVal(df.Data["manifest_path"]))
		eco := strings.TrimSpace(strVal(df.Data["ecosystem"]))
		pkgName := strings.TrimSpace(strVal(df.Data["package"]))
		pkgVer := strings.TrimSpace(strVal(df.Data["version"]))
		if pkgName == "" || pkgVer == "" || eco == "" {
			continue
		}

		vulns := db.MatchPackage(eco, pkgName, "", pkgVer)
		if len(vulns) == 0 {
			continue
		}
		reach := ClassifyDependencyReachability(targetID, df, eval)
		mKey := targetID + "\x00" + manifestPath

		for _, vuln := range vulns {
			hitsPerManifest[mKey]++
			hits = append(hits, pendingDepHit{
				targetID:     targetID,
				manifestPath: manifestPath,
				ecosystem:    eco,
				pkgName:      pkgName,
				pkgVer:       pkgVer,
				vuln:         vuln,
				reach:        reach,
			})
		}
	}

	var out []core.Finding
	for _, h := range hits {
		vulnCopy := h.vuln
		sev := ClassifyNdaySeverity(vulnCopy, h.reach)
		cveLabel := primaryVulnLabel(vulnCopy)
		title := truncateTitle72(fmt.Sprintf("%s %s · %s", h.pkgName, h.pkgVer, cveLabel))

		mKey := h.targetID + "\x00" + h.manifestPath
		assetID := fmt.Sprintf("%s:repo:%s", h.targetID, h.manifestPath)
		if hitsPerManifest[mKey] > 1 {
			assetID = fmt.Sprintf("%s:repo:%s:%s", h.targetID, h.manifestPath, h.pkgName)
		}

		ev := map[string]any{
			"host":              h.targetID,
			"manifest_path":     h.manifestPath,
			"ecosystem":         h.ecosystem,
			"package":           h.pkgName,
			"installed_version": h.pkgVer,
			"fixed_version":     vulnCopy.FixedVersion,
			"cve":               vulnCopy.CVE,
			"osv_id":            vulnCopy.ID,
			"kev":               vulnCopy.KEV,
			"epss":              vulnCopy.EPSS,
			"cvss":              vulnCopy.CVSS,
			"reachability":      string(h.reach.Level),
		}

		f := core.Finding{
			RuleID:   ruleID,
			Module:   ModuleName,
			Title:    title,
			Severity: sev,
			Impact:   vulnCopy.Impact,
			Asset: core.Asset{
				Type:     "dependency",
				ID:       assetID,
				Name:     h.pkgName,
				Host:     h.targetID,
				Location: h.manifestPath,
				Scope:    core.AssetScopeRepo,
			},
			Reachability: h.reach,
			Vuln:         &vulnCopy,
			Remediation:  buildDependencyRemediation(h.targetID, h.manifestPath, h.ecosystem, h.pkgName, h.pkgVer, vulnCopy.FixedVersion, cveLabel),
			Explanation:  buildDependencyExplanation(h.targetID, h.manifestPath, h.pkgName, h.pkgVer, vulnCopy, h.reach),
			Status:       core.StatusNew,
			FirstSeenAt:  eval.Now,
			LastSeenAt:   eval.Now,
		}
		f.SetEvidence(ev)
		f.EnsureFingerprint(fmt.Sprintf("%s:%s@%s:%s", h.manifestPath, h.pkgName, h.pkgVer, cveLabel))
		out = append(out, f)
	}

	return core.RankFindings(out)
}

// ClassifyNdaySeverity deterministically computes RiskLevel from KEV, reachability exposure, and CVSS base score.
func ClassifyNdaySeverity(vuln core.VulnIntel, reach core.Reachability) core.RiskLevel {
	if vuln.KEV {
		if reach.IsPublic() {
			return core.RiskCritical
		}
		if reach.Level == core.ReachInstalledNotRunning {
			return core.RiskMedium
		}
		return core.RiskHigh
	}

	if reach.Level == core.ReachInstalledNotRunning {
		return core.RiskLow
	}

	if reach.IsPublic() {
		switch {
		case vuln.CVSS >= 9.0:
			return core.RiskCritical
		case vuln.CVSS >= 7.0:
			return core.RiskHigh
		case vuln.CVSS >= 4.0:
			return core.RiskMedium
		default:
			return core.RiskLow
		}
	}

	// Internal-only or local-only exposure attenuates non-KEV CVSS severity by one tier.
	switch {
	case vuln.CVSS >= 9.0:
		return core.RiskHigh
	case vuln.CVSS >= 7.0:
		return core.RiskMedium
	default:
		return core.RiskLow
	}
}

func primaryVulnLabel(v core.VulnIntel) string {
	if v.CVE != "" {
		return v.CVE
	}
	return v.ID
}

var serviceDisplayNames = map[string]string{
	"jenkins":        "Jenkins",
	"nginx":          "Nginx",
	"redis":          "Redis",
	"redis-server":   "Redis",
	"openssh-server": "OpenSSH",
	"grafana":        "Grafana",
	"traefik":        "Traefik",
	"caddy":          "Caddy",
}

func formatPackageFindingTitle(pkgName, pkgVer, cveLabel string, isReachableKEV bool, sock *SocketMatch) string {
	if isReachableKEV && sock != nil && sock.Port > 0 {
		disp := serviceDisplayNames[strings.ToLower(pkgName)]
		if disp == "" {
			disp = pkgName
		}
		return truncateTitle72(fmt.Sprintf("%s %s on %s:%d · %s", disp, pkgVer, sock.BindAddress, sock.Port, cveLabel))
	}
	return truncateTitle72(fmt.Sprintf("%s %s · %s", pkgName, pkgVer, cveLabel))
}

func truncateTitle72(s string) string {
	s = strings.ReplaceAll(s, "!", "")
	runes := []rune(s)
	if len(runes) <= 72 {
		return s
	}
	return string(runes[:69]) + "..."
}

func buildPackageAttackPath(targetID, pkgName, pkgVer string, vuln core.VulnIntel, reach core.Reachability, sock *SocketMatch) []string {
	if reach.Level == core.ReachInstalledNotRunning {
		return nil
	}
	var path []string
	if sock != nil && sock.Port > 0 {
		path = append(path, fmt.Sprintf("%s %s:%d (%s)", targetID, sock.BindAddress, sock.Port, reach.Level))
	} else {
		path = append(path, fmt.Sprintf("%s (%s)", targetID, reach.Level))
	}
	path = append(path, fmt.Sprintf("%s %s", pkgName, pkgVer))
	if vuln.KEV {
		path = append(path, fmt.Sprintf("%s (CISA KEV · EPSS %.4f)", primaryVulnLabel(vuln), vuln.EPSS))
	} else {
		path = append(path, fmt.Sprintf("%s (EPSS %.4f · CVSS %.1f)", primaryVulnLabel(vuln), vuln.EPSS, vuln.CVSS))
	}
	path = append(path, fmt.Sprintf("%s on %s", vuln.Impact, targetID))
	return path
}

func buildPackageRemediation(targetID, pkgName, installedVer, fixedVer, manager, ecosystem, cve string) core.RemediationPlan {
	var cmds []string
	switch strings.ToLower(manager) {
	case "apk":
		cmds = []string{fmt.Sprintf("sudo apk update && sudo apk upgrade %s", pkgName)}
	case "rpm":
		cmds = []string{fmt.Sprintf("sudo dnf upgrade -y %s", pkgName)}
	default:
		cmds = []string{
			"sudo apt-get update",
			fmt.Sprintf("sudo apt-get install --only-upgrade -y %s", pkgName),
		}
	}
	notes := fmt.Sprintf("Upgrade %s to %s or later", pkgName, nonEmptyOr(fixedVer, "latest patched release"))
	return core.RemediationPlan{
		TemplateID: TemplateUpgradePackageID,
		Params: map[string]string{
			"host":              targetID,
			"package":           pkgName,
			"installed_version": installedVer,
			"fixed_version":     fixedVer,
			"manager":           nonEmptyOr(manager, "dpkg"),
			"ecosystem":         ecosystem,
			"cve":               cve,
		},
		Commands: cmds,
		Notes:    notes,
	}
}

func buildDependencyRemediation(targetID, manifestPath, ecosystem, depName, installedVer, fixedVer, cve string) core.RemediationPlan {
	var cmds []string
	switch strings.ToLower(ecosystem) {
	case "go", "golang":
		goVer := fixedVer
		if goVer != "" && !strings.HasPrefix(goVer, "v") {
			goVer = "v" + goVer
		}
		if goVer == "" {
			goVer = "latest"
		}
		cmds = []string{
			fmt.Sprintf("go get %s@%s", depName, goVer),
			"go mod tidy",
		}
	case "npm":
		targetVer := nonEmptyOr(fixedVer, "latest")
		cmds = []string{fmt.Sprintf("npm install %s@%s", depName, targetVer)}
	case "pypi", "python":
		if fixedVer != "" {
			cmds = []string{fmt.Sprintf("pip install --upgrade '%s>=%s'", depName, fixedVer)}
		} else {
			cmds = []string{fmt.Sprintf("pip install --upgrade %s", depName)}
		}
	default:
		cmds = []string{fmt.Sprintf("# Update %s in %s to %s", depName, manifestPath, nonEmptyOr(fixedVer, "patched version"))}
	}
	notes := fmt.Sprintf("Update %s in %s to %s", depName, manifestPath, nonEmptyOr(fixedVer, "latest patched version"))
	return core.RemediationPlan{
		TemplateID: TemplateUpgradeDependencyID,
		Params: map[string]string{
			"host":              targetID,
			"manifest_path":     manifestPath,
			"ecosystem":         ecosystem,
			"package":           depName,
			"installed_version": installedVer,
			"fixed_version":     fixedVer,
			"cve":               cve,
		},
		Commands: cmds,
		Notes:    notes,
	}
}

func buildPackageExplanation(targetID, pkgName, pkgVer string, vuln core.VulnIntel, reach core.Reachability, sock *SocketMatch) string {
	label := primaryVulnLabel(vuln)
	if sock != nil && sock.Port > 0 {
		return fmt.Sprintf("%s %s on %s listens on %s:%d (%s) and matches %s (EPSS %.4f, fixed in %s).",
			pkgName, pkgVer, targetID, sock.BindAddress, sock.Port, reach.Level, label, vuln.EPSS, nonEmptyOr(vuln.FixedVersion, "upstream patch"))
	}
	return fmt.Sprintf("%s %s on %s (%s) matches %s (EPSS %.4f, fixed in %s).",
		pkgName, pkgVer, targetID, reach.Level, label, vuln.EPSS, nonEmptyOr(vuln.FixedVersion, "upstream patch"))
}

func buildDependencyExplanation(targetID, manifestPath, depName, depVer string, vuln core.VulnIntel, reach core.Reachability) string {
	return fmt.Sprintf("%s %s in %s on %s (%s) matches %s (EPSS %.4f, fixed in %s).",
		depName, depVer, manifestPath, targetID, reach.Level, primaryVulnLabel(vuln), vuln.EPSS, nonEmptyOr(vuln.FixedVersion, "upstream patch"))
}

func nonEmptyOr(val, fallback string) string {
	if strings.TrimSpace(val) != "" {
		return val
	}
	return fallback
}

// aiImagePackageFacts derives package facts from versioned AI service container images
// (e.g. ghcr.io/berriai/litellm:main-v1.55.3), so N-day matching covers services shipped as images.
func aiImagePackageFacts(eval core.EvalContext, existing []core.Fact) []core.Fact {
	seen := make(map[string]bool, len(existing))
	for _, pf := range existing {
		seen[pf.TargetID+"|"+strings.ToLower(strVal(pf.Data["name"]))+"|"+strVal(pf.Data["version"])] = true
	}
	var out []core.Fact
	for _, cf := range eval.FactsOfKind(collectors.FactContainerRuntime) {
		svc, ver, ok := core.AIPackageFromImage(strVal(cf.Data["image"]))
		if !ok || ver == "" {
			continue
		}
		key := cf.TargetID + "|" + strings.ToLower(svc.Package) + "|" + ver
		if seen[key] {
			continue
		}
		seen[key] = true
		port := 0
		if hp := core.PublishedHostPorts(strSliceVal(cf.Data["ports"])); len(hp) > 0 {
			port = hp[0]
		}
		f := core.NewFact("nday.container_image", cf.TargetID, collectors.FactHostPackage, "image:"+svc.Package+"@"+ver, map[string]any{
			"name":           svc.Package,
			"source":         "",
			"version":        ver,
			"ecosystem":      svc.Ecosystem,
			"manager":        "container_image",
			"running":        true,
			"listening_port": port,
			"container":      strVal(cf.Data["name"]),
		})
		f.CollectedAt = cf.CollectedAt
		out = append(out, f)
	}
	return out
}

// aiServiceVersionPackageFacts derives package facts for self-hosted AI services whose socket carries the version
// the service reported itself (L0 response header or opt-in version endpoint), so OSV matching applies to them.
func aiServiceVersionPackageFacts(eval core.EvalContext, existing []core.Fact) []core.Fact {
	seen := make(map[string]bool, len(existing))
	for _, pf := range existing {
		seen[pf.TargetID+"|"+strings.ToLower(strVal(pf.Data["name"]))+"|"+strVal(pf.Data["version"])] = true
	}
	var out []core.Fact
	for _, sf := range eval.FactsOfKind(collectors.FactHostSocket) {
		ver := strings.TrimSpace(strVal(sf.Data["version"]))
		svc, ok := core.AIServiceBySlug(strVal(sf.Data["service"]))
		if !ok || ver == "" || svc.Package == "" {
			continue
		}
		key := sf.TargetID + "|" + strings.ToLower(svc.Package) + "|" + ver
		if seen[key] {
			continue
		}
		seen[key] = true
		f := core.NewFact("nday.service_version", sf.TargetID, collectors.FactHostPackage, "service:"+svc.Package+"@"+ver, map[string]any{
			"name":           svc.Package,
			"source":         "",
			"version":        ver,
			"ecosystem":      svc.Ecosystem,
			"manager":        "service_version",
			"running":        true,
			"listening_port": intVal(sf.Data["port"]),
		})
		f.CollectedAt = sf.CollectedAt
		out = append(out, f)
	}
	return out
}
