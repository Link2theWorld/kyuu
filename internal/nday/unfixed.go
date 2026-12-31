package nday

import (
	"cmp"
	"regexp"
	"slices"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	// worstScore begins the highest class of CVSS. A server has hundreds of holes without an update, and next to nobody
	// fixes the smaller ones.
	worstScore = 9.0
	// unfixedFollow is how long after its publication a hole still waits for an update. After that the distribution has
	// decided against one.
	unfixedFollow = 365 * 24 * time.Hour
)

// tracker matches the records in which Debian and Ubuntu follow a hole until they fix it.
var tracker = regexp.MustCompile(`^(DEBIAN|UBUNTU)-(CVE-\d{4}-\d+)$`)

// fresh reports whether a hole without an update still counts.
func fresh(published, now time.Time) bool { return now.Sub(published) < unfixedFollow }

// unfixed returns which of the holes in pkg count although no update ends them: the worst ones, where others can reach
// them. It returns nil when the owner does not want to hear of them.
func (p *program) unfixed(db *IntelDB, eval core.EvalContext, pkg installedPackage) func(core.VulnIntel) bool {
	if eval.Config == nil || !eval.Config.Upkeep.ReportUnfixed {
		return nil
	}
	var wayTo func(core.VulnIntel) (core.Reachability, bool)
	return func(v core.VulnIntel) bool {
		if v.CVSS < worstScore || v.Local || !fresh(v.Published, eval.Now) {
			return false
		}
		if wayTo == nil {
			_, at, _ := p.mostExposed([]installedPackage{pkg}, eval)
			wayTo = func(core.VulnIntel) (core.Reachability, bool) { return at, false }
			if p.kernel != nil {
				wayTo = p.waysToKernel(db, eval, at)
			}
		}
		at, _ := wayTo(v)
		return at.IsPublic() || at.Level == core.ReachInternalOnly
	}
}

// Dropped reports whether the audits stopped looking for f, which is only about holes without an update. Nobody fixed it.
func Dropped(f core.Finding, cfg *core.Config, now time.Time) bool {
	if f.RuleID != RuleVulnPackageID || f.Vuln == nil || f.Vuln.FixedVersion != "" || f.Vuln.KEV {
		return false
	}
	published, err := time.Parse(time.DateOnly, strVal(f.Evidence["published"]))
	return !cfg.Upkeep.ReportUnfixed || err == nil && !fresh(published, now)
}

// followed returns the CVE of a record in which Debian or Ubuntu follows a hole, or "" when it is so old that nobody would
// hear of it any more.
func followed(id string, now time.Time) string {
	m := tracker.FindStringSubmatch(id)
	if m == nil || compareCVEs(m[2], "CVE-"+now.Add(-unfixedFollow).Format("2006")+"-0") < 0 {
		return ""
	}
	return m[2]
}

// worstInKernels returns those of the records, which follow holes in kernels, that are about one of the worst, in a part
// of the kernel that others can reach. The database has the scores of all of them.
func (db *IntelDB) worstInKernels(records map[string]string, now time.Time) []string {
	var out []string
	for id := range records {
		s := db.score(followed(id, now))
		if _, serves := s.server(); s.fromAfar() && (serves || s.everyHost()) && estimateCVSSFromVector(s.Vector) >= worstScore && fresh(s.Published, now) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// outOfDate returns the records of the worst holes that OSV did not name for pkgs although the database has them without
// a fixed version. It names a hole for the version of a package that has it, and does not tell when an update ends it.
func (db *IntelDB) outOfDate(pkgs []PackageRef, named map[string]bool) []string {
	asked := map[string][]string{} // systems by package
	for _, p := range pkgs {
		if at := asked[p.Name]; !slices.Contains(at, p.Ecosystem) {
			asked[p.Name] = append(at, p.Ecosystem)
		}
	}
	db.mu.RLock()
	defer db.mu.RUnlock()
	var out []string
	for _, v := range db.vulns {
		if named[v.ID] || !slices.ContainsFunc(v.Affected, func(a osvAffected) bool {
			return a.firstFix() == "" && slices.ContainsFunc(asked[a.Package.Name], func(eco string) bool { return ecosystemsMatch(a.Package.Ecosystem, eco) })
		}) {
			continue
		}
		if slices.ContainsFunc(v.holes(), func(id string) bool {
			_, kev := db.kev[id]
			return kev || estimateCVSSFromVector(cmp.Or(db.scores[id].Vector, v.vector())) >= worstScore
		}) {
			out = append(out, v.ID)
		}
	}
	slices.Sort(out)
	return out
}
