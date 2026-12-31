package cloud

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// Whoever copies the key of an application signs in without a failure. What gives it away is where it is used from, and
// that takes a memory longer than the lookback: one fact per application with the networks it signed in from.

const (
	// FactKindAppNetworks is the fact with the networks that one service principal signed in from. It has no
	// signInFactKindPrefix: TrackAppNetworks keeps it, not the retention of detections.
	FactKindAppNetworks = "idp.app_networks"

	RuleIdPSPNewNetwork      = "idp.service_principal_new_network"
	TemplateIdPReplaceAppKey = "IDP-07/replace-application-key"

	// The numbers are KYUU's own. They leave out hosted runners, functions and programs that move often.
	appSignInHistory    = 7 * 24 * time.Hour // observed before a network can be new; also how long it is reported
	appSignInDays       = 5                  // days with sign-ins in that time
	appRegularDays      = 3                  // days that make a network a usual one
	maxAppUsualNetworks = 5
	maxAppOccasional    = 1 // networks used on fewer days than that
	maxAppMoves         = 1 // networks that came later than appSignInHistory
	appNetworkForgotten = 90 * 24 * time.Hour
	maxAppNetworks      = maxListedItems
	appsMovedTogether   = 3 // applications at the same new network share one finding

	// Microsoft runs Azure and its own services in this network:
	// https://learn.microsoft.com/en-us/azure/internet-peering/overview
	microsoftASN     = 8075
	microsoftNetwork = "AS8075"
)

// microsoftTenants own the applications of Microsoft itself:
// https://learn.microsoft.com/en-us/troubleshoot/entra/entra-id/governance/verify-first-party-apps-sign-in
var microsoftTenants = map[string]bool{
	"f8cdef31-a31e-4b4a-93e4-5f571e91255a": true,
	"72f988bf-86f1-41af-91ab-2d7cd011db47": true,
}

// appNetwork is one network that a service principal signed in from with a key.
type appNetwork struct {
	Network string    `json:"network"`
	Address string    `json:"address"` // the last one
	ASN     int64     `json:"asn,omitempty"`
	KeyID   string    `json:"key_id,omitempty"` // the last one
	First   time.Time `json:"first_seen_at"`
	Last    time.Time `json:"last_seen_at"`
	Days    []string  `json:"days"`          // the latest days with a sign-in, at most appSignInDays
	New     bool      `json:"new,omitempty"` // it appeared when the usual networks were known
}

// reported says whether a new network still belongs into a finding.
func (n appNetwork) reported(at time.Time) bool { return n.New && at.Sub(n.First) < appSignInHistory }

// appNetworks is the data of a FactKindAppNetworks fact.
type appNetworks struct {
	Provider    string       `json:"provider"`
	TenantID    string       `json:"tenant_id"`
	AppID       string       `json:"app_id"`
	PrincipalID string       `json:"service_principal_id,omitempty"`
	Name        string       `json:"service_principal"`
	External    bool         `json:"external,omitempty"`
	HighImpact  []string     `json:"high_impact_permissions,omitempty"`
	First       time.Time    `json:"first_seen_at"`
	Last        time.Time    `json:"last_seen_at"`
	Networks    []appNetwork `json:"networks,omitempty"`
}

// add merges other sign-ins from the same network.
func (n *appNetwork) add(m appNetwork) {
	if m.Last.After(n.Last) {
		n.Address, n.ASN, n.KeyID, n.Last = m.Address, m.ASN, m.KeyID, m.Last
	}
	if m.First.Before(n.First) {
		n.First = m.First
	}
	n.Days = append(n.Days, m.Days...)
	slices.Sort(n.Days)
	n.Days = slices.Compact(n.Days)
	n.Days = n.Days[max(0, len(n.Days)-appSignInDays):]
}

// observeAppNetworks sums up the sign-ins of one round. Applications of Microsoft are left out. Sign-ins without a key,
// such as those of GitHub Actions with a federated identity, count as use only: there is nothing to steal.
func observeAppNetworks(events []signInEvent, provider, tenant string) []appNetworks {
	apps, networks := make(map[string]*appNetworks), make(map[string]map[string]*appNetwork)
	for _, e := range events {
		if e.outcome != signInSucceeded || microsoftTenants[e.owner] || safeID(e.user) == "" {
			continue
		}
		at := e.at.Truncate(time.Second)
		r := apps[e.user]
		if r == nil {
			r = &appNetworks{Provider: provider, TenantID: tenant, AppID: e.user, First: at}
			apps[e.user], networks[e.user] = r, make(map[string]*appNetwork)
		}
		if !at.Before(r.Last) {
			r.PrincipalID, r.Name, r.External, r.Last = safeID(e.userID), orUnknown(e.name), otherTenant(e.owner, tenant), at
		}
		if at.Before(r.First) {
			r.First = at
		}
		if ip, err := netip.ParseAddr(e.addr); err != nil || e.keyless || !ip.IsGlobalUnicast() || ip.IsPrivate() {
			continue
		}
		n := appNetwork{Network: e.group, Address: e.addr, ASN: e.asn, KeyID: e.keyID, First: at, Last: at, Days: []string{at.Format(time.DateOnly)}}
		if e.asn == microsoftASN {
			// Programs on Azure change address inside the network of Microsoft.
			n.Network = microsoftNetwork
		}
		if old := networks[e.user][n.Network]; old != nil {
			old.add(n)
		} else {
			networks[e.user][n.Network] = &n
		}
	}
	out := make([]appNetworks, 0, len(apps))
	for _, id := range sortedKeys(apps) {
		for _, n := range networks[id] {
			apps[id].Networks = append(apps[id].Networks, *n)
		}
		apps[id].latest()
		out = append(out, *apps[id])
	}
	return out
}

// latest keeps the networks used last.
func (r *appNetworks) latest() {
	slices.SortFunc(r.Networks, func(a, b appNetwork) int {
		return cmp.Or(b.Last.Compare(a.Last), strings.Compare(a.Network, b.Network))
	})
	r.Networks = r.Networks[:min(len(r.Networks), maxAppNetworks)]
}

// otherTenant reports whether an application is registered in another tenant than the configured one, which can also be
// configured by a domain name. Then it is not known.
func otherTenant(owner, tenant string) bool {
	return owner != "" && graphIDPattern.MatchString(tenant) && !strings.EqualFold(owner, tenant)
}

// join adds the sign-ins of a later round. A network that is not known yet is new when the application has usual ones.
func (r *appNetworks) join(seen appNetworks) {
	before := *r
	before.Networks = slices.Clone(r.Networks)
	if seen.Last.After(r.Last) {
		r.Name, r.PrincipalID, r.External, r.Last = seen.Name, seen.PrincipalID, seen.External, seen.Last
	}
	if seen.First.Before(r.First) {
		r.First = seen.First
	}
	for _, n := range seen.Networks {
		if i := slices.IndexFunc(r.Networks, func(old appNetwork) bool { return old.Network == n.Network }); i >= 0 {
			r.Networks[i].add(n)
			continue
		}
		n.New = n.Network != microsoftNetwork && before.settled(n.First)
		r.Networks = append(r.Networks, n)
	}
}

// settled reports whether an application signed in from a few known networks for long enough, so that another one stands
// out at a time. Hosted runners, functions and programs that move often never settle.
func (r appNetworks) settled(at time.Time) bool {
	if at.Sub(r.First) < appSignInHistory {
		return false
	}
	days := make(map[string]bool)
	known, regular, moved := 0, 0, 0
	for _, n := range r.Networks {
		if n.reported(at) {
			continue
		}
		known++
		for _, day := range n.Days {
			days[day] = true
		}
		if len(n.Days) >= appRegularDays {
			regular++
		}
		if n.First.Sub(r.First) >= appSignInHistory {
			moved++
		}
	}
	return regular > 0 && len(days) >= appSignInDays && known <= maxAppUsualNetworks && known-regular <= maxAppOccasional && moved <= maxAppMoves
}

func appNetworkFacts(collector, targetID string, apps []appNetworks, now time.Time) []core.Fact {
	out := make([]core.Fact, 0, len(apps))
	for _, r := range apps {
		f := core.NewFact(collector, targetID, FactKindAppNetworks, r.AppID, decode[map[string]any](r))
		f.CollectedAt = now
		out = append(out, f)
	}
	return out
}

// TrackAppNetworks joins the networks of this round with the stored ones and says which are new. An application without a
// stored fact is only learned. apps are the facts of the application inventory, if it is on: they say what an application
// may do. The result replaces the facts of this round.
func TrackAppNetworks(target string, current, stored, apps []core.Fact, now time.Time) []core.Fact {
	known := make(map[string]*appNetworks)
	for _, f := range stored {
		r := decode[appNetworks](f.Data)
		r.Networks = slices.DeleteFunc(r.Networks, func(n appNetwork) bool { return now.Sub(n.Last) > appNetworkForgotten })
		if now.Sub(r.Last) <= appNetworkForgotten {
			known[r.AppID] = &r
		}
	}
	for _, f := range current {
		if seen := decode[appNetworks](f.Data); known[seen.AppID] == nil {
			known[seen.AppID] = &seen
		} else {
			known[seen.AppID].join(seen)
		}
	}
	rights := make(map[string]AppAccess)
	for _, f := range apps {
		a := decode[AppAccess](f.Data)
		rights[a.AppID] = a
	}
	out := make([]appNetworks, 0, len(known))
	for _, id := range sortedKeys(known) {
		r := known[id]
		r.latest()
		r.HighImpact, r.External = rights[id].HighImpact, r.External || rights[id].External
		out = append(out, *r)
	}
	return appNetworkFacts(CollectorIDEntraSignIns, target, out, now)
}

// newNetworkRule reports applications that signed in from a new network, for appSignInHistory. Applications that turned up
// together at one network are one finding: a move of the server that they share.
var newNetworkRule = core.RuleFunc{RuleID: RuleIdPSPNewNetwork, ModuleName: ModuleCloudIdentity,
	Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
		now := evalNow(eval)
		type place struct{ target, network, app string }
		reported := make(map[place]bool) // by the rules that saw a second sign as well
		for _, f := range eval.FactsOfKind(FactKindSPSignInAfterFail) {
			reported[place{f.TargetID, strVal(f.Data, "source_network"), strVal(f.Data, "app_id")}] = true
		}
		for _, f := range eval.FactsOfKind(FactKindSPSharedSource) {
			reported[place{f.TargetID, strVal(f.Data, "source_network"), ""}] = true
		}

		at := make(map[place][]appNetworks) // each with the one network that is new
		usual := make(map[string][]appNetwork)
		for _, f := range eval.FactsOfKind(FactKindAppNetworks) {
			r := decode[appNetworks](f.Data)
			for _, n := range r.Networks {
				if !n.reported(now) {
					usual[f.TargetID+r.AppID] = append(usual[f.TargetID+r.AppID], n)
					continue
				}
				if len(r.HighImpact) == 0 && (reported[place{f.TargetID, n.Network, r.AppID}] || reported[place{f.TargetID, n.Network, ""}]) {
					continue
				}
				one := r
				one.Networks = []appNetwork{n}
				at[place{f.TargetID, n.Network, ""}] = append(at[place{f.TargetID, n.Network, ""}], one)
			}
		}
		groups := make(map[place][]appNetworks)
		for p, apps := range at {
			if len(apps) >= appsMovedTogether {
				groups[p] = apps
				continue
			}
			for _, r := range apps {
				own := place{p.target, "", r.AppID}
				groups[own] = append(groups[own], r)
			}
		}
		var out []core.Finding
		for p, apps := range groups {
			out = append(out, newNetworkFinding(p.target, cmp.Or(p.app, "network:"+p.network), apps, usual, now))
		}
		sortFindingsDeterministically(out)
		return out, nil
	}}

// newNetworkFinding takes one application with all its new networks, or several with the same one.
func newNetworkFinding(target, key string, apps []appNetworks, usual map[string][]appNetwork, now time.Time) core.Finding {
	slices.SortFunc(apps, func(a, b appNetworks) int {
		return cmp.Or(len(b.HighImpact)-len(a.HighImpact), strings.Compare(a.Name, b.Name), a.Networks[0].First.Compare(b.Networks[0].First))
	})
	var names, ids, outside, fresh, addresses, keys, before, rights []string
	first, last := apps[0].Networks[0].First, apps[0].Networks[0].Last
	familiar := true // every new network belongs to a provider that the application already runs at
	for _, r := range apps {
		n := r.Networks[0]
		names, ids = mergeUniqueStrings(names, []string{r.Name}), mergeUniqueStrings(ids, []string{r.AppID})
		if r.External {
			outside = mergeUniqueStrings(outside, []string{r.Name})
		}
		fresh, addresses = mergeUniqueStrings(fresh, []string{n.Network}), mergeUniqueStrings(addresses, []string{n.Address})
		if n.KeyID != "" {
			keys = mergeUniqueStrings(keys, []string{n.KeyID})
		}
		same := false
		for _, u := range usual[target+r.AppID] {
			before = mergeUniqueStrings(before, []string{u.Network})
			same = same || n.ASN > 0 && u.ASN == n.ASN
		}
		familiar = familiar && same
		rights = mergeUniqueStrings(rights, r.HighImpact)
		if n.First.Before(first) {
			first = n.First
		}
		if n.Last.After(last) {
			last = n.Last
		}
	}
	level := 1
	if len(rights) > 0 {
		level++
	}
	if familiar {
		level--
	}

	name, title := names[0], "Service principal signed in from a new network · "+clipRunes(names[0], 23)
	if len(ids) > 1 {
		name, title = fmt.Sprintf("%s +%d", names[0], len(ids)-1), fmt.Sprintf("%d service principals signed in from %s", len(ids), fresh[0])
	}
	explanation := fmt.Sprintf("%s signed in from %s at %s. Networks known before: %s.",
		clipRunes(strings.Join(names, ", "), 200), strings.Join(capped(fresh), ", "), first.Format(time.RFC3339), orUnknown(strings.Join(capped(before), ", ")))
	if len(rights) > 0 {
		explanation += " Permissions: " + strings.Join(capped(rights), ", ") + "."
	}
	f := core.Finding{
		RuleID: RuleIdPSPNewNetwork, Module: ModuleCloudIdentity, Title: title, Impact: core.ImpactRootOrEscape,
		Severity:     []core.RiskLevel{core.RiskLow, core.RiskMedium, core.RiskHigh}[level],
		Asset:        core.Asset{Type: "idp_service_principal", ID: target + ":sp:" + key, Name: name, Host: target, Location: apps[0].Provider, Scope: core.AssetScopeHost},
		Reachability: core.Reachability{Level: core.ReachPublicInferred, Sources: []string{"idp"}},
		Explanation:  explanation, Status: core.StatusNew, FirstSeenAt: now, LastSeenAt: now,
		Remediation: core.RemediationPlan{TemplateID: TemplateIdPReplaceAppKey},
	}
	f.SetEvidence(map[string]any{
		"provider": apps[0].Provider, "tenant_id": apps[0].TenantID,
		"service_principals": capped(names), "app_ids": capped(ids), "service_principal_count": len(ids), "run_by_others": capped(outside),
		"source_networks": capped(fresh), "source_addresses": capped(addresses), "usual_networks": capped(before),
		"signed_in_at": first.Format(time.RFC3339), "last_seen_at": last.Format(time.RFC3339),
		"key_ids": capped(keys), "high_impact_permissions": capped(rights), "mitre_techniques": []string{mitreCloudAccounts},
	})
	f.EnsureFingerprint(target + "|" + key)
	return f
}

// writeReplaceAppKey starts with the harmless reason, a server that moved. The key of an application of another company
// is in the hands of that company: here it can only be turned off until then, which the incident guide of Microsoft does
// as well: https://learn.microsoft.com/en-us/security/operations/incident-response-playbook-compromised-malicious-app
func writeReplaceAppKey(f core.Finding) core.RemediationPlan {
	at, outside := strVal(f.Evidence, "signed_in_at"), strSliceVal(f.Evidence, "run_by_others")
	own := slices.DeleteFunc(strSliceVal(f.Evidence, "service_principals"), func(name string) bool { return slices.Contains(outside, name) })
	var plan core.RemediationPlan
	if len(own) > 0 {
		page, _, _ := strings.Cut(signInPages["entra_id"].app, " → {name}")
		names := clipRunes(strings.Join(own, ", "), 200)
		plan.Before = append(plan.Before, remediation.Note("app_moved", "names", names, "time", at), remediation.Note("app_new_key", "names", names, "page", page))
	}
	if len(outside) > 0 {
		names := clipRunes(strings.Join(outside, ", "), 200)
		plan.Before = append(plan.Before, remediation.Note("app_vendor_moved", "names", names, "time", at),
			remediation.Note("app_vendor_off", "names", names, "page", "Entra ID → Enterprise apps → Properties → Enabled for users to sign-in?"))
	}
	if ids := strSliceVal(f.Evidence, "key_ids"); len(ids) > 0 {
		plan.Before = append(plan.Before, remediation.Note("app_used_keys", "ids", strings.Join(ids, ", ")))
	}
	return plan
}
