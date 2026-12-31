package nday

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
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
		var affected []installedPackage
		for _, pkg := range p.packages {
			if pkg.holes = db.reportable(pkg.Package, p.unfixed(db, eval, pkg)); len(pkg.holes) > 0 {
				affected = append(affected, pkg)
			}
		}
		if len(affected) == 0 {
			continue
		}
		pkg, reach, sock := p.mostExposed(affected, eval)
		// The other packages of the program have the same holes, or some that the advisory lists for them alone.
		holes := pkg.holes
		for _, other := range affected {
			for _, v := range other.holes {
				if !slices.ContainsFunc(holes, func(have core.VulnIntel) bool { return holeID(have) == holeID(v) }) {
					v.Package, v.InstalledVersion = pkg.Name, pkg.holes[0].InstalledVersion
					holes = append(holes, v)
				}
			}
		}
		if isReachableKEV := slices.ContainsFunc(holes, func(v core.VulnIntel) bool { return v.KEV }) && reach.Level != core.ReachInstalledNotRunning; isReachableKEV == wantReachableKEV {
			out = append(out, p.finding(ruleID, db, eval, affected, pkg, holes, reach, sock))
		}
	}
	return core.RankFindings(out)
}

// reportable returns the holes in p that an update ends, and those that attackers use. The others wait for a fixed
// version: nobody can end them, and only those count that also names. It can be nil.
func (db *IntelDB) reportable(p Package, also func(core.VulnIntel) bool) []core.VulnIntel {
	return slices.DeleteFunc(db.MatchPackage(p), func(v core.VulnIntel) bool {
		return v.FixedVersion == "" && !v.KEV && !IsMalicious(v) && (also == nil || !also(v)) || slices.Contains(p.Patched, holeID(v))
	})
}

// openHoles returns the holes that no update ends.
func openHoles(holes []core.VulnIntel) []string {
	var out []string
	for _, v := range holes {
		if v.FixedVersion == "" {
			out = append(out, holeID(v))
		}
	}
	slices.Sort(out)
	return out
}

// program is what the packages of a host that were built from one source package make up. An update replaces all of
// them, so their holes make one finding.
type program struct {
	targetID string
	name     string // tells it apart from the other programs of the host, whatever its version
	manager  string
	packages []installedPackage
	kernel   *kernel           // set when the program is the kernel that the host runs
	sshd     *installedPackage // set when it has to be updated first, see bindsOpenSSL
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
	fact  core.Fact
	holes []core.VulnIntel // those that count, see reportable
}

// installedPrograms returns the programs of all hosts.
func installedPrograms(eval core.EvalContext) []*program {
	facts := eval.FactsOfKind(collectors.FactHostPackage)
	facts = append(facts, aiImagePackageFacts(eval)...)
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
	kernels, sshd := map[string][]installedPackage{}, map[string]*installedPackage{}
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
		if str("manager") == "rpm" && pkg.bindsOpenSSL() {
			sshd[f.TargetID] = &pkg
		}
		name := strings.Join([]string{str("container"), str("copy"), cmp.Or(pkg.Source, pkg.Name)}, "\x00")
		p := index[f.TargetID+"\x00"+name]
		if p == nil {
			p = &program{targetID: f.TargetID, name: name, manager: str("manager"), host: hosts[f.TargetID]}
			index[f.TargetID+"\x00"+name] = p
			out = append(out, p)
		}
		p.packages = append(p.packages, pkg)
	}
	for _, id := range slices.Sorted(maps.Keys(kernels)) {
		if k := runningKernel(kernels[id], hosts[id].kernel); k != nil {
			out = append(out, &program{
				targetID: id, name: "kernel", manager: strVal(k.image.fact.Data["manager"]), packages: []installedPackage{k.image}, kernel: k, host: hosts[id],
			})
		}
	}
	for _, p := range out {
		if p.manager == "rpm" && p.name != "\x00\x00openssh" {
			p.sshd = sshd[p.targetID]
		}
	}
	return out
}

// anyOpenSSL is the sshd of Red Hat Enterprise Linux 9.4. Those of 9.0 to 9.3 do not start with a later OpenSSL than the
// one of their release, and this one does.
const anyOpenSSL = "8.7p1-38"

// bindsOpenSSL reports whether a package is an sshd that starts with one minor version of OpenSSL only. Many updates
// bring a later one along, like those of curl, Python and systemd.
func (p installedPackage) bindsOpenSSL() bool {
	return p.Name == "openssh-server" && strings.HasPrefix(p.Version, "8.7p1-") && CompareEcosystemVersions(p.Ecosystem, "ECOSYSTEM", p.Version, anyOpenSSL) < 0
}

// isThirdParty reports whether somebody else than the distribution built a package. The advisories of the distribution
// are about packages of its own: nginx 1:1.26 of nginx.org is not older than nginx 2:1.20 of Red Hat.
func isThirdParty(f core.Fact) bool {
	other, _ := boolVal(f.Data["third_party"])
	return other
}

// mostExposed returns the package that represents the program, one of pkgs, and how attackers reach it. The package with
// the port that strangers reach best comes first, then one that runs, then the one that is called like the program.
func (p *program) mostExposed(pkgs []installedPackage, eval core.EvalContext) (best installedPackage, reach core.Reachability, sock *SocketMatch) {
	if p.kernel != nil {
		return pkgs[0], core.Reachability{Level: core.ReachLocalOnly, Sources: []string{"package_runtime"}, Detail: p.host.kernel + " runs"}, nil
	}
	rank := func(pkg installedPackage) int {
		_, known := core.ServiceNamed(pkg.Name)
		return 2*btoi(pkg.Name == pkg.Source) + btoi(known || pkg.Source != "" && strings.HasPrefix(pkg.Name, pkg.Source))
	}
	for i, pkg := range pkgs {
		r, s := ClassifyPackageReachability(p.targetID, pkg.fact, eval)
		if i == 0 || isHigherReachability(r, reach) || !isHigherReachability(reach, r) && rank(pkg) > rank(best) {
			best, reach, sock = pkg, r, s
		}
	}
	return best, reach, sock
}

func (p *program) finding(ruleID string, db *IntelDB, eval core.EvalContext, affected []installedPackage, pkg installedPackage, holes []core.VulnIntel, reach core.Reachability, sock *SocketMatch) core.Finding {
	wayTo := func(core.VulnIntel) (at core.Reachability, unsure bool) { return reach, false }
	if p.kernel != nil {
		wayTo = p.waysToKernel(db, eval, reach)
	}
	means := func(v core.VulnIntel) core.RiskLevel {
		at, unsure := wayTo(v)
		s := ClassifyNdaySeverity(v, at)
		if v.FixedVersion == "" && !at.IsPublic() && s.Weight() > core.RiskMedium.Weight() {
			s = core.RiskMedium // there is nothing to do but wait
		}
		// Nobody knows whether the program uses the part of a library that has the hole. An update would settle it.
		unsure = unsure || v.FixedVersion == "" && sock != nil && sock.LoadedBy != ""
		if unsure && !v.KEV && s.Weight() > core.RiskMedium.Weight() {
			s = core.RiskMedium
		}
		return s
	}
	vuln, ids := db.Summarize(pkg.Package, holes, means)
	reach, _ = wayTo(vuln)
	open := openHoles(holes)
	severity := core.RiskLow
	for _, v := range holes {
		if s := means(v); s.Weight() > severity.Weight() {
			severity = s
		}
	}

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
		"hole_count":        len(ids),
		"holes":             ids[:min(len(ids), maxHolesListed)],
	}
	if len(open) > 0 {
		ev["open_holes"] = open
	}
	if vuln.FixedVersion == "" && !vuln.Published.IsZero() {
		ev["published"] = vuln.Published.Format(time.DateOnly)
	}
	if held := p.held(); len(held) > 0 {
		ev["held"] = held
	}
	if apart := p.versionedApart(); len(apart) > 0 {
		ev["versioned_apart"] = apart
	}
	if p.sshd != nil {
		ev["first"] = p.sshd.Name + " >= " + anyOpenSSL
	}
	if p.host.services {
		ev["services"] = p.services()
	}
	if v := p.newestOffered(affected, eval.Now, vuln.FixedVersion); v != "" {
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
		if sock.LoadedBy != "" {
			ev["loaded_by"] = sock.LoadedBy
		}
	}
	f := core.Finding{
		RuleID:   ruleID,
		Module:   ModuleName,
		Title:    formatPackageFindingTitle(pkg.Name, version, holesLabel(vuln, ids), ruleID == RuleKEVReachableID, sock),
		Severity: severity,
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
		Explanation:  buildPackageExplanation(p.targetID, pkg.Name, version, vuln, ids, open, reach, sock),
		Status:       core.StatusNew,
		FirstSeenAt:  eval.Now,
		LastSeenAt:   eval.Now,
	}
	f.SetEvidence(ev)
	// Rule, version and holes change while the program waits for its update. It stays the same finding.
	f.Fingerprint = core.ComputeFingerprint("nday.program", p.targetID, p.name)
	f.EnsureFingerprint("")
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
	var out []string
	if p.sshd != nil && p.sshd.held() {
		out = append(out, p.sshd.Name)
	}
	if p.kernel != nil {
		return append(out, p.kernel.held...)
	}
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

// newestOffered returns the newest version that the host can get of the affected packages when it is older than the
// fixed one. It is "" when the host fetched the lists of its package sources too long ago to tell.
func (p *program) newestOffered(affected []installedPackage, now time.Time, fixed string) string {
	if fixed == "" || p.kernel != nil || now.Sub(p.host.lists) > 48*time.Hour {
		return ""
	}
	newest := ""
	for _, pkg := range affected {
		v := cmp.Or(strVal(pkg.fact.Data["offered"]), pkg.SourceVersion, pkg.Version)
		if newest == "" || CompareEcosystemVersions(pkg.Ecosystem, "ECOSYSTEM", v, newest) > 0 {
			newest = v
		}
	}
	if CompareEcosystemVersions(affected[0].Ecosystem, "ECOSYSTEM", newest, fixed) >= 0 {
		return ""
	}
	return newest
}

// maxHolesListed limits the list in the evidence: a kernel of last year has hundreds.
const maxHolesListed = 50

// DependencyHoles returns the worst hole of a dependency with the version that ends its holes, the IDs of all holes,
// and those of the holes that stay. For a version that an attacker published, nothing else counts.
func (db *IntelDB) DependencyHoles(pkg Package) (worst core.VulnIntel, ids, open []string) {
	holes := db.reportable(pkg, nil)
	if malicious := slices.DeleteFunc(slices.Clone(holes), func(v core.VulnIntel) bool { return !IsMalicious(v) }); len(malicious) > 0 {
		holes = malicious
	}
	if len(holes) == 0 {
		return worst, nil, nil
	}
	worst, ids = db.Summarize(pkg, holes, nil)
	return worst, ids, openHoles(holes)
}

// composerPrograms are packages of Composer whose advisories go by another name.
var composerPrograms = map[string]string{"magento/product-community-edition": "magento/community-edition"}

// patchesFrom says who closes holes in a program with patches that leave its version as it is.
var patchesFrom = map[string]string{"magento/community-edition": "Adobe"}

func evaluateRepoDependencies(ruleID string, db *IntelDB, eval core.EvalContext) []core.Finding {
	var out []core.Finding
	seen := map[string]bool{}
	for _, fact := range eval.FactsOfKind(collectors.FactRepoDependency) {
		str := func(key string) string { return strings.TrimSpace(strVal(fact.Data[key])) }
		pkg := Package{Ecosystem: str("ecosystem"), Name: str("package"), Version: str("version"), Patched: strSliceVal(fact.Data["patched"])}
		pkg.Source = composerPrograms[pkg.Name]
		if pkg.Ecosystem == "" {
			continue
		}
		vuln, holes, open := db.DependencyHoles(pkg)
		if len(holes) == 0 {
			continue
		}
		targetID, manifest := fact.TargetID, str("manifest_path")
		reach := ClassifyDependencyReachability(targetID, fact, eval)
		ev := maps.Clone(fact.Data) // says how it was installed
		delete(ev, "version")
		maps.Copy(ev, map[string]any{
			"host":              targetID,
			"manifest_path":     manifest,
			"ecosystem":         pkg.Ecosystem,
			"package":           pkg.Name,
			"installed_version": pkg.Version,
			"fixed_version":     vuln.FixedVersion,
			"cve":               vuln.CVE,
			"osv_id":            vuln.ID,
			"kev":               vuln.KEV,
			"epss":              vuln.EPSS,
			"cvss":              vuln.CVSS,
			"reachability":      string(reach.Level),
			"hole_count":        len(holes),
			"holes":             holes[:min(len(holes), maxHolesListed)],
		})
		patches := patchesFrom[pkg.Source]
		if patches != "" && vuln.FixedVersion != "" {
			// Some records only list versions with the hole, and not the one that ends it.
			next := pkg
			next.Version = vuln.FixedVersion
			_, still, _ := db.DependencyHoles(next)
			open = slices.DeleteFunc(open, func(id string) bool { return !slices.Contains(still, id) })
		}
		if len(open) == 0 {
			patches = ""
		} else if ev["open_holes"] = open; patches != "" {
			ev["patches_from"] = patches
		}
		name := cmp.Or(str("program"), pkg.Name)
		f := core.Finding{
			RuleID:   ruleID,
			Module:   ModuleName,
			Title:    truncateTitle72(fmt.Sprintf("%s %s · %s", name, pkg.Version, holesLabel(vuln, holes))),
			Severity: ClassifyNdaySeverity(vuln, reach),
			Impact:   vuln.Impact,
			Asset: core.Asset{
				Type:     "dependency",
				ID:       fmt.Sprintf("%s:repo:%s:%s", targetID, manifest, pkg.Name),
				Name:     name,
				Host:     targetID,
				Location: manifest,
				Scope:    core.AssetScopeRepo,
			},
			Reachability: reach,
			Vuln:         &vuln,
			Remediation: core.RemediationPlan{TemplateID: TemplateUpgradeDependencyID, Params: map[string]string{
				"host":              targetID,
				"manifest_path":     manifest,
				"ecosystem":         pkg.Ecosystem,
				"package":           pkg.Name,
				"installed_version": pkg.Version,
				"fixed_version":     vuln.FixedVersion,
				"cve":               holeID(vuln),
			}},
			Explanation: buildDependencyExplanation(targetID, manifest, name, pkg.Version, vuln, holes, open, patches, reach),
			Status:      core.StatusNew,
			FirstSeenAt: eval.Now,
			LastSeenAt:  eval.Now,
		}
		f.SetEvidence(ev)
		// Version and holes change while the dependency waits for its update. It stays the same finding.
		another := ""
		if seen[f.Asset.ID] {
			another = pkg.Version
		}
		seen[f.Asset.ID] = true
		f.EnsureFingerprint(another)
		out = append(out, f)
	}
	return core.RankFindings(out)
}

// ClassifyNdaySeverity deterministically computes RiskLevel from KEV, reachability exposure, and CVSS base score.
func ClassifyNdaySeverity(vuln core.VulnIntel, reach core.Reachability) core.RiskLevel {
	if IsMalicious(vuln) {
		return core.RiskCritical // it ran when it was installed
	}
	if vuln.Local && reach.IsPublic() {
		reach.Level = core.ReachLocalOnly // the port does not help with it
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

func formatPackageFindingTitle(pkgName, pkgVer, cveLabel string, isReachableKEV bool, sock *SocketMatch) string {
	if isReachableKEV && sock != nil && sock.Port > 0 && sock.LoadedBy == "" {
		name := pkgName
		if svc, ok := core.ServiceNamed(pkgName); ok {
			name = svc.Display
		}
		return truncateTitle72(fmt.Sprintf("%s %s on %s:%d · %s", name, pkgVer, sock.BindAddress, sock.Port, cveLabel))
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

func buildPackageExplanation(targetID, pkgName, pkgVer string, vuln core.VulnIntel, holes, open []string, reach core.Reachability, sock *SocketMatch) string {
	switch {
	case sock != nil && sock.LoadedBy != "":
		return fmt.Sprintf("%s %s on %s is loaded by %s, which listens on %s:%d (%s), and matches %s.",
			pkgName, pkgVer, targetID, sock.LoadedBy, sock.BindAddress, sock.Port, reach.Level, describeHoles(vuln, holes, open, ""))
	case sock != nil && sock.Port > 0:
		return fmt.Sprintf("%s %s on %s listens on %s:%d (%s) and matches %s.",
			pkgName, pkgVer, targetID, sock.BindAddress, sock.Port, reach.Level, describeHoles(vuln, holes, open, ""))
	}
	return fmt.Sprintf("%s %s on %s (%s) matches %s.", pkgName, pkgVer, targetID, reach.Level, describeHoles(vuln, holes, open, ""))
}

func buildDependencyExplanation(targetID, manifestPath, depName, depVer string, vuln core.VulnIntel, holes, open []string, patches string, reach core.Reachability) string {
	return fmt.Sprintf("%s %s in %s on %s (%s) matches %s.", depName, depVer, manifestPath, targetID, reach.Level, describeHoles(vuln, holes, open, patches))
}

// describeHoles names the worst of the holes and the version that ends all of them but open. patches is who publishes
// patches for these, or "".
func describeHoles(worst core.VulnIntel, holes, open []string, patches string) string {
	text := fmt.Sprintf("%s (EPSS %.4f)", holeID(worst), worst.EPSS)
	if n := len(holes) - 1; n > 0 {
		text += fmt.Sprintf(" and %d more", n)
	}
	switch {
	case patches != "" && worst.FixedVersion == "":
		return text + ", fixed by security patches of " + patches
	case patches != "" && len(open) > 0:
		return text + ", fixed in " + worst.FixedVersion + ", and for " + strings.Join(open, ", ") + " by security patches of " + patches
	case worst.FixedVersion == "":
		return text + ", no fixed version yet"
	case len(open) > 0:
		return text + ", fixed in " + worst.FixedVersion + " except " + strings.Join(open, ", ")
	}
	return text + ", fixed in " + worst.FixedVersion
}

// aiImagePackageFacts derives package facts from versioned AI service container images
// (e.g. ghcr.io/berriai/litellm:main-v1.55.3), so N-day matching covers services shipped as images.
func aiImagePackageFacts(eval core.EvalContext) []core.Fact {
	var out []core.Fact
	for _, cf := range eval.FactsOfKind(collectors.FactContainerRuntime) {
		svc, ver, ok := core.AIPackageFromImage(strVal(cf.Data["image"]))
		if !ok || ver == "" {
			continue
		}
		port := 0
		if published := core.PublishedPorts(strSliceVal(cf.Data["ports"])); len(published) > 0 {
			port = published[0].Host
		}
		name := strVal(cf.Data["name"])
		f := core.NewFact("nday.container_image", cf.TargetID, collectors.FactHostPackage, "image:"+name+":"+svc.Package+"@"+ver, map[string]any{
			"name":           svc.Package,
			"source":         "",
			"version":        ver,
			"ecosystem":      svc.Ecosystem,
			"manager":        "container_image",
			"running":        true,
			"listening_port": port,
			"container":      name,
		})
		f.CollectedAt = cf.CollectedAt
		out = append(out, f)
	}
	return out
}

// aiServiceVersionPackageFacts derives package facts for self-hosted AI services whose socket carries the version
// the service reported itself (L0 response header or opt-in version endpoint), so OSV matching applies to them.
func aiServiceVersionPackageFacts(eval core.EvalContext, existing []core.Fact) []core.Fact {
	sockets := slices.SortedStableFunc(slices.Values(eval.FactsOfKind(collectors.FactHostSocket)), func(a, b core.Fact) int {
		return intVal(a.Data["port"]) - intVal(b.Data["port"])
	})
	// Seen from outside, a port does not name the container behind it.
	containers := map[string]string{}
	for _, sf := range sockets {
		if c := strVal(sf.Data["container"]); c != "" {
			containers[sf.TargetID+"|"+strconv.Itoa(intVal(sf.Data["port"]))] = c
		}
	}
	seen, copies := map[string]bool{}, map[string]bool{}
	for _, pf := range existing {
		seen[pf.TargetID+"|"+strings.ToLower(strVal(pf.Data["name"]))+"|"+strVal(pf.Data["version"])] = true
	}
	var out []core.Fact
	for _, sf := range sockets {
		ver, port := strings.TrimSpace(strVal(sf.Data["version"])), intVal(sf.Data["port"])
		svc, ok := core.AIServiceBySlug(strVal(sf.Data["service"]))
		if !ok || ver == "" || svc.Package == "" {
			continue
		}
		program := sf.TargetID + "|" + strings.ToLower(svc.Package)
		if seen[program+"|"+ver] {
			continue
		}
		seen[program+"|"+ver] = true
		data := map[string]any{
			"name":           svc.Package,
			"source":         "",
			"version":        ver,
			"ecosystem":      svc.Ecosystem,
			"manager":        "service_version",
			"running":        true,
			"listening_port": port,
		}
		if container := containers[sf.TargetID+"|"+strconv.Itoa(port)]; container != "" {
			data["container"] = container
		} else if copies[program] {
			data["copy"] = strconv.Itoa(port) // the first one keeps the name of the program for itself
		} else {
			copies[program] = true
		}
		f := core.NewFact("nday.service_version", sf.TargetID, collectors.FactHostPackage, "service:"+svc.Package+"@"+ver, data)
		f.CollectedAt = sf.CollectedAt
		out = append(out, f)
	}
	return out
}
