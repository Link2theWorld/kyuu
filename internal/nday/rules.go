package nday

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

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
	var out []core.Finding
	for _, p := range installedPrograms(eval) {
		holes := map[string][]core.VulnIntel{}
		var affected []installedPackage
		for _, pkg := range p.packages {
			if found := db.MatchPackage(pkg.Package); len(found) > 0 {
				holes[pkg.Name] = found
				affected = append(affected, pkg)
			}
		}
		if len(affected) == 0 {
			continue
		}
		pkg, reach, sock := mostExposed(p.targetID, affected, eval)
		// The other packages of the program have the same holes, or some that the advisory lists for them alone.
		all := holes[pkg.Name]
		for _, other := range affected {
			for _, v := range holes[other.Name] {
				if !slices.ContainsFunc(all, func(have core.VulnIntel) bool { return holeID(have) == holeID(v) }) {
					all = append(all, v)
				}
			}
		}

		fixable, open := all[:0:0], all[:0:0]
		for _, v := range all {
			switch {
			case v.FixedVersion != "":
				fixable = append(fixable, v)
			case v.KEV && reach.IsPublic():
				// Attackers use the hole and reach it. The others without a fixed version wait for one.
				open = append(open, v)
			}
		}
		for _, group := range [][]core.VulnIntel{fixable, open} {
			if len(group) == 0 {
				continue
			}
			vuln, ids := db.Summarize(pkg.Package, group)
			if isReachableKEV := vuln.KEV && reach.Level != core.ReachInstalledNotRunning; isReachableKEV == wantReachableKEV {
				out = append(out, p.finding(ruleID, eval, pkg, vuln, ids, reach, sock))
			}
		}
	}
	return core.RankFindings(out)
}

// program is what the packages of a host that were built from one source package make up. An update replaces all of
// them, so their holes make one finding.
type program struct {
	targetID string
	manager  string
	packages []installedPackage
	kernel   *kernel // set when the program is the kernel that the host runs
	host     hostPackages
}

// hostPackages is what the audit read about all packages of a host.
type hostPackages struct {
	ecosystem string
	kernel    string    // release that runs
	services  bool      // whether it read which services run them
	lists     time.Time // when the host fetched the lists of its package sources
}

type installedPackage struct {
	Package
	fact core.Fact
}

// installedPrograms returns the programs of all hosts.
func installedPrograms(eval core.EvalContext) []*program {
	facts := eval.FactsOfKind(collectors.FactHostPackage)
	facts = append(facts, aiImagePackageFacts(eval, facts)...)
	facts = append(facts, aiServiceVersionPackageFacts(eval, facts)...)

	hosts := map[string]hostPackages{}
	for _, f := range eval.FactsOfKind(collectors.FactHostMeta) {
		h := hostPackages{ecosystem: strings.TrimSpace(strVal(f.Data["ecosystem"])), kernel: strings.TrimSpace(strVal(f.Data["kernel"]))}
		h.services, _ = boolVal(f.Data["package_services_read"])
		h.lists, _ = time.Parse(time.RFC3339, strVal(f.Data["package_lists_at"]))
		hosts[f.TargetID] = h
	}

	var out []*program
	index := map[string]*program{}
	kernels := map[string][]installedPackage{}
	for _, f := range facts {
		str := func(key string) string { return strings.TrimSpace(strVal(f.Data[key])) }
		pkg := installedPackage{fact: f, Package: Package{
			Ecosystem: cmp.Or(str("ecosystem"), hosts[f.TargetID].ecosystem), Name: str("name"), Version: str("version"),
			Source: str("source"), SourceVersion: str("source_version"), Module: str("module"),
		}}
		if pkg.Name == "" || pkg.Version == "" || isThirdParty(f) {
			continue
		}
		if pkg.ofKernel() {
			kernels[f.TargetID] = append(kernels[f.TargetID], pkg)
			continue
		}
		key := strings.Join([]string{
			f.TargetID, str("manager"), str("container"), cmp.Or(pkg.Source, pkg.Name), cmp.Or(pkg.SourceVersion, pkg.Version),
		}, "\x00")
		p := index[key]
		if p == nil {
			p = &program{targetID: f.TargetID, manager: str("manager"), host: hosts[f.TargetID]}
			index[key] = p
			out = append(out, p)
		}
		p.packages = append(p.packages, pkg)
	}
	for _, id := range slices.Sorted(maps.Keys(kernels)) {
		if k := runningKernel(kernels[id], hosts[id].kernel); k != nil {
			out = append(out, &program{
				targetID: id, manager: strVal(k.image.fact.Data["manager"]), packages: []installedPackage{k.image}, kernel: k, host: hosts[id],
			})
		}
	}
	return out
}

// isThirdParty reports whether somebody else than the distribution built a package. The advisories of the distribution
// are about packages of its own: nginx 1:1.26 of nginx.org is not older than nginx 2:1.20 of Red Hat.
func isThirdParty(f core.Fact) bool {
	other, _ := boolVal(f.Data["third_party"])
	return other
}

// mostExposed returns the package that represents a program: the one with the port that strangers reach best, else one
// that runs, else the one that is called like the program.
func mostExposed(targetID string, pkgs []installedPackage, eval core.EvalContext) (installedPackage, core.Reachability, *SocketMatch) {
	best, reach, sock := pkgs[0], core.Reachability{}, (*SocketMatch)(nil)
	for i, pkg := range pkgs {
		r, s := ClassifyPackageReachability(targetID, pkg.fact, eval)
		if i == 0 || isHigherReachability(r, reach) || r.Level == reach.Level && pkg.Name == pkg.Source {
			best, reach, sock = pkg, r, s
		}
	}
	return best, reach, sock
}

func (p *program) finding(ruleID string, eval core.EvalContext, pkg installedPackage, vuln core.VulnIntel, holes []string, reach core.Reachability, sock *SocketMatch) core.Finding {
	version := vuln.InstalledVersion
	params := map[string]string{
		"host":              p.targetID,
		"package":           pkg.Name,
		"installed_version": version,
		"fixed_version":     vuln.FixedVersion,
		"manager":           p.manager,
		"ecosystem":         pkg.Ecosystem,
		"cve":               holeID(vuln),
	}
	ev := map[string]any{
		"host":              p.targetID,
		"package":           pkg.Name,
		"packages":          p.names(),
		"installed_version": version,
		"fixed_version":     vuln.FixedVersion,
		"ecosystem":         pkg.Ecosystem,
		"manager":           p.manager,
		"cve":               vuln.CVE,
		"osv_id":            vuln.ID,
		"kev":               vuln.KEV,
		"epss":              vuln.EPSS,
		"cvss":              vuln.CVSS,
		"reachability":      string(reach.Level),
		"hole_count":        len(holes),
		"holes":             holes[:min(len(holes), maxHolesListed)],
	}
	if held := p.held(); len(held) > 0 {
		ev["held"] = held
	}
	if apart := p.versionedApart(); len(apart) > 0 {
		ev["versioned_apart"] = apart
	}
	if p.host.services {
		ev["services"] = p.services()
	}
	if v := p.newestOffered(eval.Now, vuln.FixedVersion); v != "" {
		ev["newest_offered"] = v
	}
	if container := strVal(pkg.fact.Data["container"]); container != "" {
		ev["container"] = container
	}
	if p.kernel != nil {
		p.kernel.describe(ev, vuln.FixedVersion)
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
		Title:    formatPackageFindingTitle(pkg.Name, version, holesLabel(vuln, holes), ruleID == RuleKEVReachableID, sock),
		Severity: ClassifyNdaySeverity(vuln, reach),
		Impact:   vuln.Impact,
		Asset: core.Asset{
			Type:  "package",
			ID:    fmt.Sprintf("%s:pkg:%s", p.targetID, pkg.Name),
			Name:  pkg.Name,
			Host:  p.targetID,
			Scope: core.AssetScopeHost,
		},
		Reachability: reach,
		Vuln:         &vuln,
		AttackPath:   buildPackageAttackPath(p.targetID, pkg.Name, version, vuln, reach, sock),
		Remediation:  core.RemediationPlan{TemplateID: TemplateUpgradePackageID, Params: params},
		Explanation:  buildPackageExplanation(p.targetID, pkg.Name, version, vuln, holes, reach, sock),
		Status:       core.StatusNew,
		FirstSeenAt:  eval.Now,
		LastSeenAt:   eval.Now,
	}
	f.SetEvidence(ev)
	f.EnsureFingerprint(fmt.Sprintf("%s@%s:%s", pkg.Name, version, holeID(vuln)))
	return f
}

// names returns the packages that an update of the program replaces.
func (p *program) names() []string {
	if p.kernel != nil {
		return p.kernel.updates
	}
	var out []string
	for _, pkg := range p.packages {
		if !slices.Contains(out, pkg.Name) {
			out = append(out, pkg.Name)
		}
	}
	slices.Sort(out)
	return out
}

// held returns the packages that the administrator excluded from updates.
func (p *program) held() []string {
	if p.kernel != nil {
		return p.kernel.held
	}
	var out []string
	for _, pkg := range p.packages {
		if pkg.held() && !slices.Contains(out, pkg.Name) {
			out = append(out, pkg.Name)
		}
	}
	return out
}

func (p installedPackage) held() bool {
	held, _ := boolVal(p.fact.Data["held"])
	return held
}

// versionedApart returns the packages with another version than the source package that they were built from.
func (p *program) versionedApart() []string {
	var out []string
	for _, pkg := range p.packages {
		_, version, epoch := strings.Cut(pkg.Version, ":")
		if !epoch {
			version = pkg.Version
		}
		if pkg.SourceVersion != "" && pkg.SourceVersion != version && !slices.Contains(out, pkg.Name) {
			out = append(out, pkg.Name)
		}
	}
	return out
}

// services returns the systemd units that run code of the program.
func (p *program) services() []string {
	out := []string{}
	for _, pkg := range p.packages {
		for _, unit := range strSliceVal(pkg.fact.Data["services"]) {
			if !slices.Contains(out, unit) {
				out = append(out, unit)
			}
		}
	}
	slices.Sort(out)
	return out
}

// newestOffered returns the newest version that the host can get when it is older than the fixed one. It is "" when the
// host fetched the lists of its package sources too long ago to tell.
func (p *program) newestOffered(now time.Time, fixed string) string {
	if fixed == "" || p.kernel != nil || now.Sub(p.host.lists) > 48*time.Hour {
		return ""
	}
	newest := ""
	for _, pkg := range p.packages {
		v := cmp.Or(strVal(pkg.fact.Data["offered"]), pkg.SourceVersion, pkg.Version)
		if newest == "" || CompareEcosystemVersions(pkg.Ecosystem, "ECOSYSTEM", v, newest) > 0 {
			newest = v
		}
	}
	if CompareEcosystemVersions(p.packages[0].Ecosystem, "ECOSYSTEM", newest, fixed) >= 0 {
		return ""
	}
	return newest
}

// maxHolesListed limits the list in the evidence: a kernel of last year has hundreds.
const maxHolesListed = 50

// DependencyHoles returns the worst hole of a dependency and the IDs of all of them: those that an update ends, or else
// those that attackers use. For a version that an attacker published, nothing else counts.
func (db *IntelDB) DependencyHoles(pkg Package) (worst core.VulnIntel, ids []string) {
	var fixable, used []core.VulnIntel
	for _, v := range db.MatchPackage(pkg) {
		switch {
		case v.FixedVersion != "":
			fixable = append(fixable, v)
		case v.KEV || IsMalicious(v):
			used = append(used, v)
		}
	}
	if len(fixable) == 0 || slices.ContainsFunc(used, IsMalicious) {
		fixable = used
	}
	if len(fixable) == 0 {
		return worst, nil
	}
	return db.Summarize(pkg, fixable)
}

func evaluateRepoDependencies(ruleID string, db *IntelDB, eval core.EvalContext) []core.Finding {
	type hit struct {
		fact  core.Fact
		pkg   Package
		vuln  core.VulnIntel
		holes []string
	}
	var hits []hit
	perManifest := map[string]int{}
	for _, f := range eval.FactsOfKind(collectors.FactRepoDependency) {
		str := func(key string) string { return strings.TrimSpace(strVal(f.Data[key])) }
		pkg := Package{Ecosystem: str("ecosystem"), Name: str("package"), Version: str("version")}
		if pkg.Ecosystem == "" {
			continue
		}
		vuln, ids := db.DependencyHoles(pkg)
		if len(ids) == 0 {
			continue
		}
		hits = append(hits, hit{f, pkg, vuln, ids})
		perManifest[f.TargetID+"\x00"+str("manifest_path")]++
	}

	var out []core.Finding
	for _, h := range hits {
		targetID, manifest := h.fact.TargetID, strings.TrimSpace(strVal(h.fact.Data["manifest_path"]))
		reach := ClassifyDependencyReachability(targetID, h.fact, eval)
		assetID := fmt.Sprintf("%s:repo:%s", targetID, manifest)
		if perManifest[targetID+"\x00"+manifest] > 1 {
			assetID += ":" + h.pkg.Name
		}
		ev := maps.Clone(h.fact.Data) // says how it was installed
		delete(ev, "version")
		maps.Copy(ev, map[string]any{
			"host":              targetID,
			"manifest_path":     manifest,
			"ecosystem":         h.pkg.Ecosystem,
			"package":           h.pkg.Name,
			"installed_version": h.pkg.Version,
			"fixed_version":     h.vuln.FixedVersion,
			"cve":               h.vuln.CVE,
			"osv_id":            h.vuln.ID,
			"kev":               h.vuln.KEV,
			"epss":              h.vuln.EPSS,
			"cvss":              h.vuln.CVSS,
			"reachability":      string(reach.Level),
			"hole_count":        len(h.holes),
			"holes":             h.holes[:min(len(h.holes), maxHolesListed)],
		})
		f := core.Finding{
			RuleID:   ruleID,
			Module:   ModuleName,
			Title:    truncateTitle72(fmt.Sprintf("%s %s · %s", h.pkg.Name, h.pkg.Version, holesLabel(h.vuln, h.holes))),
			Severity: ClassifyNdaySeverity(h.vuln, reach),
			Impact:   h.vuln.Impact,
			Asset: core.Asset{
				Type:     "dependency",
				ID:       assetID,
				Name:     h.pkg.Name,
				Host:     targetID,
				Location: manifest,
				Scope:    core.AssetScopeRepo,
			},
			Reachability: reach,
			Vuln:         &h.vuln,
			Remediation: core.RemediationPlan{TemplateID: TemplateUpgradeDependencyID, Params: map[string]string{
				"host":              targetID,
				"manifest_path":     manifest,
				"ecosystem":         h.pkg.Ecosystem,
				"package":           h.pkg.Name,
				"installed_version": h.pkg.Version,
				"fixed_version":     h.vuln.FixedVersion,
				"cve":               holeID(h.vuln),
			}},
			Explanation: buildDependencyExplanation(targetID, manifest, h.pkg.Name, h.pkg.Version, h.vuln, h.holes, reach),
			Status:      core.StatusNew,
			FirstSeenAt: eval.Now,
			LastSeenAt:  eval.Now,
		}
		f.SetEvidence(ev)
		f.EnsureFingerprint(fmt.Sprintf("%s:%s@%s:%s", manifest, h.pkg.Name, h.pkg.Version, holeID(h.vuln)))
		out = append(out, f)
	}
	return core.RankFindings(out)
}

// ClassifyNdaySeverity deterministically computes RiskLevel from KEV, reachability exposure, and CVSS base score.
func ClassifyNdaySeverity(vuln core.VulnIntel, reach core.Reachability) core.RiskLevel {
	if IsMalicious(vuln) {
		return core.RiskCritical // it ran when it was installed
	}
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

// IsMalicious reports whether the record is about a package that an attacker published, not about a mistake in it.
func IsMalicious(v core.VulnIntel) bool { return strings.HasPrefix(v.ID, "MAL-") }

func holeID(v core.VulnIntel) string { return cmp.Or(v.CVE, v.ID) }

// holesLabel names the worst hole and the number of the others.
func holesLabel(worst core.VulnIntel, holes []string) string {
	if len(holes) > 1 {
		return fmt.Sprintf("%s +%d", holeID(worst), len(holes)-1)
	}
	return holeID(worst)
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
		path = append(path, fmt.Sprintf("%s (CISA KEV · EPSS %.4f)", holeID(vuln), vuln.EPSS))
	} else {
		path = append(path, fmt.Sprintf("%s (EPSS %.4f · CVSS %.1f)", holeID(vuln), vuln.EPSS, vuln.CVSS))
	}
	path = append(path, fmt.Sprintf("%s on %s", vuln.Impact, targetID))
	return path
}

func buildPackageExplanation(targetID, pkgName, pkgVer string, vuln core.VulnIntel, holes []string, reach core.Reachability, sock *SocketMatch) string {
	if sock != nil && sock.Port > 0 {
		return fmt.Sprintf("%s %s on %s listens on %s:%d (%s) and matches %s.",
			pkgName, pkgVer, targetID, sock.BindAddress, sock.Port, reach.Level, describeHoles(vuln, holes))
	}
	return fmt.Sprintf("%s %s on %s (%s) matches %s.", pkgName, pkgVer, targetID, reach.Level, describeHoles(vuln, holes))
}

func buildDependencyExplanation(targetID, manifestPath, depName, depVer string, vuln core.VulnIntel, holes []string, reach core.Reachability) string {
	return fmt.Sprintf("%s %s in %s on %s (%s) matches %s.", depName, depVer, manifestPath, targetID, reach.Level, describeHoles(vuln, holes))
}

func describeHoles(worst core.VulnIntel, holes []string) string {
	text := fmt.Sprintf("%s (EPSS %.4f)", holeID(worst), worst.EPSS)
	if n := len(holes) - 1; n > 0 {
		text += fmt.Sprintf(" and %d more", n)
	}
	if worst.FixedVersion == "" {
		return text + ", no fixed version yet"
	}
	return text + ", fixed in " + worst.FixedVersion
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
