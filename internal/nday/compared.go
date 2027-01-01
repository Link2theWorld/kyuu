package nday

import (
	"cmp"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// NeedsSync ends a part of NotCompared that a sync with the inventory of the servers would settle.
const NeedsSync = "run kyuu intel sync --inventory"

// NotCompared returns, for each of the hosts that facts describe, a fact with the core.AdvisoriesPart of what the audit
// did not read. Without it, a host whose holes nobody looked up would have none.
func (db *IntelDB) NotCompared(facts []core.Fact, now time.Time) []core.Fact {
	if db == nil {
		return nil
	}
	db.mu.RLock()
	defer db.mu.RUnlock()

	systems := map[string]map[string]bool{} // of a host: the distribution and the languages of its projects
	streams := map[string]map[string]bool{} // of a host: programs that some advisory may or may not be about
	add := func(to map[string]map[string]bool, host, name string) {
		if to[host] == nil {
			to[host] = map[string]bool{}
		}
		to[host][name] = true
	}
	for _, f := range facts {
		if f.Collector == "fixture" {
			continue // a made-up host, whose holes are those of the seed
		}
		str := func(key string) string { return strings.TrimSpace(strVal(f.Data[key])) }
		switch system := str("ecosystem"); {
		case f.Kind == collectors.FactRepoDependency && osvEcosystems(system) != nil, f.Kind == collectors.FactHostPackage && !isThirdParty(f):
			add(systems, f.TargetID, system)
			p := Package{Ecosystem: system, Name: str("name"), Version: str("version"), Source: str("source"), SourceVersion: str("source_version"), Module: str("module")}
			if db.unclearStream(p) {
				add(streams, f.TargetID, cmp.Or(p.Module, p.Source, p.Name))
			}
		}
	}

	var out []core.Fact
	for _, host := range slices.Sorted(maps.Keys(systems)) {
		var parts, unknown, pending []string
		for _, system := range slices.Sorted(maps.Keys(systems[host])) {
			name := cmp.Or(strings.Replace(system, ":", " ", 1), "the programs of this host")
			has, asked := db.systems[system]
			if !hasAdvisories(system) || asked && !has {
				unknown = append(unknown, name)
				continue
			}
			if !asked {
				pending = append(pending, name)
			}
			if month := updatesEnded(system, now); month != "" {
				parts = append(parts, "none for "+name+" since "+month)
			}
		}
		if len(unknown) > 0 {
			parts = append(parts, "none for "+strings.Join(unknown, ", "))
		}
		if len(pending) > 0 {
			parts = append(parts, "not compared with those for "+strings.Join(pending, ", ")+" yet, "+NeedsSync)
		}
		if len(streams[host]) > 0 {
			parts = append(parts, "module stream unknown for "+strings.Join(slices.Sorted(maps.Keys(streams[host])), ", "))
		}
		if len(parts) == 0 {
			continue
		}
		for i := range parts {
			parts[i] = core.AdvisoriesPart + ": " + parts[i]
		}
		f := core.NewFact(ModuleName, host, core.FactKindUnread, core.AdvisoriesPart, map[string]any{core.HostMetaUnread: parts})
		f.CollectedAt = now
		out = append(out, f)
	}
	return out
}

// unclearStream reports whether an advisory about a module may be about p, and nobody can tell: it does not name the
// stream, or the collector could not read the one of p.
func (db *IntelDB) unclearStream(p Package) bool {
	return moduleVersion.MatchString(p.Version) && slices.ContainsFunc(db.about(p), func(v osvVulnerability) bool {
		if p.Module != "" && len(v.moduleStreams()) > 0 {
			return false
		}
		return slices.ContainsFunc(p.affectedBy(v, []string{p.Module}), func(e affectedEntry) bool {
			hit, _, _ := evaluateAffectedVersion(e.entry, p.Ecosystem, e.installed)
			return hit
		})
	})
}

// updatesEnded returns the month in which a system got its last free updates, or "" while it gets them. The advisories
// of later holes name no fixed version for it, or one that only subscribers get.
func updatesEnded(system string, now time.Time) string {
	name, version, _ := strings.Cut(system, ":")
	var last time.Time
	switch name {
	case "Ubuntu":
		released, err := time.Parse("06.01", version)
		if err != nil {
			return ""
		}
		if last = released.AddDate(0, 9, 0); released.Year()%2 == 0 && released.Month() == time.April {
			last = released.AddDate(5, 1, 0)
		}
	case "Debian":
		last, _ = time.Parse("2006-01", map[string]string{"10": "2024-06", "11": "2026-08", "12": "2028-06", "13": "2030-06"}[version])
	case "Fedora":
		last, _ = time.Parse("2006-01", map[string]string{"41": "2025-12", "42": "2026-05", "43": "2026-12", "44": "2027-06", "45": "2027-12", "46": "2028-05"}[version])
	case "Rocky Linux", "AlmaLinux", "Red Hat":
		last, _ = time.Parse("2006-01", map[string]string{"8": "2029-05", "9": "2032-05", "10": "2035-05"}[version])
	}
	if last.IsZero() || now.Before(last.AddDate(0, 1, 0)) {
		return ""
	}
	return last.Format("2006-01")
}
