package app

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/agents"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/forensics"
	"github.com/Link2theWorld/kyuu/internal/secrets"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// sectionRules names the rules that use what a section of the collector reads. Any rule may use the others.
var sectionRules = map[string][]string{
	"packages":     {"nday."},
	"dependencies": {"nday."},
	"sudoers":      {"identity.", "cloud."},
	// Names ports whose container no audit has seen.
	"container ports": nil,
	// What the audits before found there came from advisories that are still at hand.
	core.AdvisoriesPart: nil,
	core.KernelPart:     nil,
	// unknownFile decides about the files themselves.
	core.AppFilesPart: {secrets.RuleSecretInGit, secrets.RuleSecretOnWebsite},
}

// missedSince reports whether the host has a part that KYUU could read when it saw f last, that it cannot read
// now, and that f may come from.
func missedSince(gaps []store.Gap, f core.Finding, seen time.Time) bool {
	if strings.HasPrefix(f.RuleID, "l0.") {
		return false // from outside
	}
	return slices.ContainsFunc(gaps, func(g store.Gap) bool {
		if !seen.IsZero() && !g.Since.After(seen) || (core.UnreadPart{Part: g.Part}).Private() {
			return false
		}
		section, _, _ := strings.Cut(g.Part, ":")
		rules, known := sectionRules[section]
		return !known || slices.ContainsFunc(rules, func(prefix string) bool { return strings.HasPrefix(f.RuleID, prefix) })
	})
}

// appFileRules are the rules about a .env or Compose file and who gets to read it.
var appFileRules = []string{
	secrets.RuleStaticEnvToken, secrets.RulePlaintextComposeCredential, secrets.RuleSecretInGit, secrets.RuleSecretOnWebsite,
}

// unknownFile reports whether facts do not tell if f, a problem of a file, is fixed: the drive of the file does not
// answer, the search for .env and Compose files did not get to it, or it is closed now and may still hold what a
// repository should not get.
func unknownFile(facts []core.Fact, f core.Finding) bool {
	path, _ := f.Evidence["path"].(string)
	var file map[string]any
	partly := false
	for _, fact := range facts {
		if fact.TargetID != f.Asset.Host {
			continue
		}
		gone, _ := fact.Data[core.HostMetaDrivesGone].([]string)
		if slices.ContainsFunc(gone, func(drive string) bool { return strings.HasPrefix(path+"/", drive+"/") }) {
			return true
		}
		partly = partly || core.FilesUncollected(fact)
		if fact.Kind == credfile.FactKindAppFile && fact.Data["path"] == path {
			file = fact.Data
		}
	}
	if !slices.Contains(appFileRules, f.RuleID) {
		return false
	}
	if file == nil {
		return partly
	}
	return f.RuleID == secrets.RuleSecretInGit && file["opened"] == false && file["repo_path"] != nil
}

// storeMissionFindings stores what a mission found. A problem that an earlier mission found and this one did not is
// fixed when this one looked for it in the same place. Problems that only audits found are left to them.
func storeMissionFindings(ctx context.Context, st *store.Store, rules *V4RuleAuditProvider, report *agents.MissionReport, fast bool, version string, now time.Time) error {
	eval, ran := rules.evaluatedSoFar()
	var hosts []string
	for _, f := range eval.Facts {
		hosts = append(hosts, f.TargetID)
	}
	slices.Sort(hosts)
	hosts = slices.Compact(hosts)
	audited, err := rules.foundByAudits(ctx, eval)
	if err != nil {
		return err
	}

	// The report lists the parts that the forensic snapshot misses after those that the collector could not read.
	unread := core.UnreadParts(eval.Facts)
	gaps, err := st.TrackUnread(ctx, store.RunMission, hosts, unread, now)
	if err != nil {
		return err
	}
	snapshot := report.ForensicBundle != nil
	var snapshotGaps map[string][]store.Gap
	if snapshot {
		missing := slices.DeleteFunc(slices.Clone(report.Unread), func(p core.UnreadPart) bool { return slices.Contains(unread, p) })
		if snapshotGaps, err = st.TrackUnread(ctx, store.RunMission+" snapshot", hosts, missing, now); err != nil {
			return err
		}
	}

	_, err = st.UpsertRunFindings(ctx, report.Findings, store.Run{
		Kind:    store.RunMission,
		Version: version,
		Time:    now,
		Also: func(f core.Finding) []string {
			if audited[f.Fingerprint] {
				return []string{store.RunAudit}
			}
			return nil
		},
		Keep: func(f core.Finding, seen time.Time) bool {
			host := f.Asset.Host
			if fast || len(report.SourceFailures) > 0 || !slices.Contains(hosts, host) {
				return true
			}
			if f.Module == forensics.ModuleName {
				return !snapshot || missedSince(snapshotGaps[host], f, seen)
			}
			return !ran[normalizeRuleModuleName(f.Module)] || missedSince(gaps[host], f, seen) || unknownFile(eval.Facts, f)
		},
	})
	return err
}

// evaluatedSoFar returns the last evaluation of the mission and the modules that it evaluated rules of.
func (p *V4RuleAuditProvider) evaluatedSoFar() (core.EvalContext, map[string]bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.evaluated, maps.Clone(p.modules)
}

// foundByAudits returns the fingerprints of the problems that an audit finds in the facts of a mission, too. An audit
// looks at a host from inside and takes no forensic snapshot.
func (p *V4RuleAuditProvider) foundByAudits(ctx context.Context, eval core.EvalContext) (map[string]bool, error) {
	facts := slices.DeleteFunc(slices.Clone(eval.Facts), func(f core.Fact) bool {
		return core.IsExternalVantage(f) || strings.HasPrefix(f.Kind, "forensics.")
	})
	inside := core.NewEvalContext(facts, eval.Config, eval.Now)
	inside.LoginHistoryDays = eval.LoginHistoryDays
	out := make(map[string]bool)
	for _, rule := range p.reg.Rules() {
		if rule.Module() == forensics.ModuleName {
			continue
		}
		found, err := rule.Evaluate(ctx, inside)
		if err != nil {
			return nil, fmt.Errorf("app: evaluate rule %s: %w", rule.ID(), err)
		}
		for i := range found {
			found[i].SetEvidence(found[i].Evidence)
			found[i].EnsureFingerprint("")
			out[found[i].Fingerprint] = true
		}
	}
	return out, nil
}
