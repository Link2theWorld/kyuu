package core

import (
	"errors"
	"slices"
	"strings"
)

// CollectorTargetL0 is the collector ID of zero-credential L0 external recon (internal/target).
const CollectorTargetL0 = "target.l0"

// FactKindContainerInventory records that a container runtime inventory was read, including an empty one.
// Data: `source` (string), `count` (int).
const FactKindContainerInventory = "container.inventory"

// VantageExternal marks a fact observed from outside the target without host access (`Data["vantage"]`).
const VantageExternal = "external"

// HostMetaSocketsUncollected is set to true in the Data of a host.meta fact when the host was inspected
// but its listening sockets could not be read. It is absent otherwise.
const HostMetaSocketsUncollected = "listening_sockets_uncollected"

// HostMetaFilesUncollected is set to true in the Data of a host.meta fact when the search for the .env and Compose files
// of the host did not run or did not finish.
const HostMetaFilesUncollected = "app_files_uncollected"

// HostMetaDrivesGone lists in the Data of a host.meta fact the directories whose network drive did not answer.
const HostMetaDrivesGone = "drives_gone"

// HostMetaDecoyLogs is set to true in the Data of a host.meta fact when the owner of the host named logs of honeypots there.
const HostMetaDecoyLogs = "decoy_logs"

// HostMetaUnread lists in the Data of a host.meta fact the parts of the host that the collector had no
// access to, with the reason: "firewall: needs root (nft list ruleset)".
const HostMetaUnread = "unread"

// FactKindUnread lists under HostMetaUnread, as a host.meta fact does, what a collector other than that of the host was
// not allowed to read.
const FactKindUnread = "collector.unread"

// AppFilesPart begins the unread parts about the .env and Compose files of a host, and AppFilesClosed is the reason for
// those that were not opened because other accounts cannot read them either.
const (
	AppFilesPart   = "passwords and keys in files"
	AppFilesClosed = "closed to other accounts"
)

// AdvisoriesPart begins the unread parts about software that was not compared with advisories, or not with all, and
// KernelPart the one about the kernel that the host runs. Known holes there stay unseen.
const (
	AdvisoriesPart = "advisories"
	KernelPart     = "running kernel"
)

// WebServersPart begins the unread parts about what visitors of a web server meet.
const WebServersPart = "web servers"

// UnreadPart is a part of a collected host that was not read.
type UnreadPart struct {
	TargetID string `json:"target_id" yaml:"target_id"`
	Part     string `json:"part" yaml:"part"`
}

// Private reports whether p lists files that are as private as they should be. Nothing has to be done to read them.
func (p UnreadPart) Private() bool {
	return strings.HasPrefix(p.Part, AppFilesPart+": "+AppFilesClosed)
}

// UnreadParts returns the parts that the facts list as not read.
func UnreadParts(facts []Fact) []UnreadPart {
	var out []UnreadPart
	add := func(f Fact, part string) {
		if part != "" {
			out = append(out, UnreadPart{TargetID: f.TargetID, Part: SourceErrorText(part)})
		}
	}
	for _, f := range facts {
		if f.Kind != "host.meta" && f.Kind != FactKindUnread {
			continue
		}
		switch v := f.Data[HostMetaUnread].(type) {
		case []string:
			for _, part := range v {
				add(f, part)
			}
		case []any:
			for _, item := range v {
				part, _ := item.(string)
				add(f, part)
			}
		}
	}
	return out
}

// Coverage says what the stored results of the last audit cover.
type Coverage struct {
	Audited       bool // an audit stored something
	FailedSources []SourceFailure
	Unread        []UnreadPart
	Stale         []string // targets whose stored results the last audit did not renew, or that gave no answer
}

// Chosen leaves out what KYUU did not compare with advisories when the owner has not turned the comparison on: what nobody
// asked for is not missing. That a system gets no more updates is worth saying anyway.
func (c Coverage) Chosen(u UpkeepConfig) Coverage {
	on := u.CompareAdvisories
	if on != nil && *on {
		return c
	}
	c.Unread = slices.DeleteFunc(slices.Clone(c.Unread), func(p UnreadPart) bool {
		return strings.HasPrefix(p.Part, AdvisoriesPart+": ") && !strings.Contains(p.Part, " since ")
	})
	c.FailedSources = slices.DeleteFunc(slices.Clone(c.FailedSources), func(f SourceFailure) bool {
		return on != nil && f.Kind == SourceKindIntel // of the last time, before the owner turned it off
	})
	return c
}

// Read returns the facts and findings of the targets that are not stale.
func (c Coverage) Read(facts []Fact, findings []Finding) ([]Fact, []Finding) {
	if len(c.Stale) == 0 {
		return facts, findings
	}
	facts = slices.DeleteFunc(slices.Clone(facts), func(f Fact) bool { return slices.Contains(c.Stale, f.TargetID) })
	findings = slices.DeleteFunc(slices.Clone(findings), func(f Finding) bool { return slices.Contains(c.Stale, f.Asset.Host) })
	return facts, findings
}

// ErrNoResults is the failure of a target that has no results of the last audit.
var ErrNoResults = errors.New("no audit results")

// WithTargets counts a target without facts of the last audit as a failed source.
func (c Coverage) WithTargets(targets []TargetConfig, facts []Fact) Coverage {
	known := make(map[string]bool)
	facts, _ = c.Read(facts, nil)
	for _, f := range facts {
		known[f.TargetID] = true
	}
	for _, f := range c.FailedSources {
		if f.Kind == SourceKindTarget {
			known[f.ID] = true
		}
	}
	for _, t := range targets {
		if !known[t.ID] {
			c.FailedSources = append(c.FailedSources, NewSourceFailure(SourceKindTarget, t.ID, "", ErrNoResults))
		}
	}
	return c
}

// ForHosts narrows c to the named hosts. A host that has no stored results counts as a failed source.
func (c Coverage) ForHosts(hosts []string, stored func(host string) bool) Coverage {
	if !c.Audited {
		return c
	}
	named := func(id string) bool {
		return slices.ContainsFunc(hosts, func(h string) bool { return strings.EqualFold(h, id) })
	}
	out := Coverage{Audited: true, Stale: c.Stale}
	for _, f := range c.FailedSources {
		if f.Kind != SourceKindTarget || named(f.ID) {
			out.FailedSources = append(out.FailedSources, f)
		}
	}
	for _, h := range hosts {
		listed := slices.ContainsFunc(out.FailedSources, func(f SourceFailure) bool {
			return f.Kind == SourceKindTarget && strings.EqualFold(f.ID, h)
		})
		if !listed && !stored(h) {
			out.FailedSources = append(out.FailedSources, NewSourceFailure(SourceKindTarget, h, "", ErrNoResults))
		}
	}
	for _, u := range c.Unread {
		if named(u.TargetID) {
			out.Unread = append(out.Unread, u)
		}
	}
	return out
}

// HostMetaUnreached says in the Data of a host.meta fact why an outside view saw nothing of the host. It is
// absent when at least one port answered, open or closed.
const HostMetaUnreached = "unreached"

// HostUnreached returns the HostMetaUnreached reason of a host.meta fact, or "".
func HostUnreached(f Fact) string {
	if f.Kind != "host.meta" {
		return ""
	}
	why, _ := f.Data[HostMetaUnreached].(string)
	return why
}

// HostsRead counts the hosts that facts describe.
func HostsRead(facts []Fact) int {
	hosts := make(map[string]bool)
	for _, f := range facts {
		if f.Kind == "host.meta" {
			hosts[f.TargetID] = true
		}
	}
	return len(hosts)
}

// UnansweredHosts returns a failed source for each host that no host.meta fact says more of than HostUnreached.
func UnansweredHosts(facts []Fact) []SourceFailure {
	answered := make(map[string]bool)
	for _, f := range facts {
		if f.Kind == "host.meta" && HostUnreached(f) == "" {
			answered[f.TargetID] = true
		}
	}
	var out []SourceFailure
	for _, f := range facts {
		if why := HostUnreached(f); why != "" && !answered[f.TargetID] {
			out = append(out, NewSourceFailure(SourceKindTarget, f.TargetID, f.Collector, errors.New(why)))
		}
	}
	return out
}

// ErrSocketsNotRead is the failure of a host collected without its listening sockets.
var ErrSocketsNotRead = errors.New("listening ports not read: no usable ss or netstat output")

// SocketsUncollected reports whether f is a host.meta fact with HostMetaSocketsUncollected set.
func SocketsUncollected(f Fact) bool {
	missing, _ := f.Data[HostMetaSocketsUncollected].(bool)
	return missing && f.Kind == "host.meta"
}

// FilesUncollected reports whether f is a host.meta fact with HostMetaFilesUncollected set.
func FilesUncollected(f Fact) bool {
	missing, _ := f.Data[HostMetaFilesUncollected].(bool)
	return missing && f.Kind == "host.meta"
}

// IsExternalVantage reports whether a fact was observed from outside the target (L0 recon, external probes),
// so it cannot prove anything about host internals such as files, accounts, or containers.
func IsExternalVantage(f Fact) bool {
	if strings.TrimSpace(f.Collector) == CollectorTargetL0 {
		return true
	}
	if v, ok := f.Data["vantage"].(string); ok && strings.EqualFold(strings.TrimSpace(v), VantageExternal) {
		return true
	}
	return false
}

// HasInternalFacts reports whether any fact of the given kinds was collected from inside a target.
func HasInternalFacts(eval EvalContext, kinds ...string) bool {
	for _, k := range kinds {
		for _, f := range eval.FactsOfKind(k) {
			if !IsExternalVantage(f) {
				return true
			}
		}
	}
	return false
}

// HasAnyFacts reports whether any fact of the given kinds exists, regardless of vantage.
func HasAnyFacts(eval EvalContext, kinds ...string) bool {
	for _, k := range kinds {
		if len(eval.FactsOfKind(k)) > 0 {
			return true
		}
	}
	return false
}

// HostInspectionFactKinds are fact kinds that only an inside (L1) host or repository inspection produces.
var HostInspectionFactKinds = []string{
	"host.meta",
	"host.user",
	"host.authorized_key",
	"host.sudoer",
	"host.package",
	"host.socket",
	"host.proxy_route",
	"container.runtime",
	FactKindContainerInventory,
	"secret.metadata",
	"secret.app_file",
	"repo.dependency",
}

// HasHostInspection reports whether the evaluation contains evidence of an inside host or repository inspection.
func HasHostInspection(eval EvalContext) bool {
	return HasInternalFacts(eval, HostInspectionFactKinds...)
}

// HasContainerInventory reports whether container runtime state was read (including an empty inventory).
func HasContainerInventory(eval EvalContext) bool {
	return HasInternalFacts(eval, "container.runtime", FactKindContainerInventory)
}
