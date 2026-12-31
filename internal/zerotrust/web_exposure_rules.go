package zerotrust

import (
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// Public web bundle, source map, runtime config, and error page rule IDs.
const (
	RuleL0SourceMapExposed      = "l0.source_map_exposed"
	RuleL0BundleSecret          = "l0.bundle_secret"
	RuleL0BundlePublicKey       = "l0.bundle_public_key"
	RuleL0ConfigEndpointExposed = "l0.config_endpoint_exposed"
	RuleL0ErrorPageDisclosure   = "l0.error_page_disclosure"
	RuleL0BundleAPIInventory    = "l0.bundle_api_inventory"
)

// minInventoryAPIPaths is the number of distinct API paths from which bundles amount to an API list. Most sites
// call a handful of endpoints (contact form, search, session); a list this long is what a scanner would otherwise
// have to enumerate. Admin-looking paths and internal host names are reported from the first one.
const minInventoryAPIPaths = 10

// Every rule here maps to ZT-05: the finding is about what a public endpoint returns without authentication.
// ZT-01 is assessed from inside a host only, so an external key finding there would turn the law on and
// removing the key would turn it off again, which can lower the total score after a fix.

func webExposureRules(mk func(string, func(core.EvalContext) ([]core.Finding, error)) core.Rule) []core.Rule {
	return []core.Rule{
		mk(RuleL0SourceMapExposed, evaluateL0SourceMapExposed),
		mk(RuleL0BundleSecret, evaluateL0BundleSecret),
		mk(RuleL0BundlePublicKey, evaluateL0BundlePublicKey),
		mk(RuleL0ConfigEndpointExposed, evaluateL0ConfigEndpointExposed),
		mk(RuleL0ErrorPageDisclosure, evaluateL0ErrorPageDisclosure),
		mk(RuleL0BundleAPIInventory, evaluateL0BundleAPIInventory),
	}
}

func hasAssessedWebBundles(eval core.EvalContext) bool {
	for _, f := range eval.FactsOfKind(core.FactKindL0WebBundles) {
		if s := strVal(f.Data, "status"); s == "assessed" || s == "partial" {
			return true
		}
	}
	return false
}

// webOriginRef is the origin a web exposure fact was observed on.
type webOriginRef struct {
	targetID, host, origin string
	port                   int
	reach                  core.Reachability
}

func webOriginOf(f core.Fact) webOriginRef {
	ref := webOriginRef{targetID: f.TargetID, host: strings.TrimSpace(strVal(f.Data, "host")), origin: strings.TrimSpace(strVal(f.Data, "origin"))}
	if ref.host == "" {
		ref.host = f.TargetID
	}
	port, ok := intVal(f.Data, "port")
	if !ok || port <= 0 {
		port = 443
	}
	ref.port = port
	ref.reach = core.Reachability{Level: core.ReachPublicVerified, Verified: true, Sources: []string{"l0_http_recon"}}
	if private, _ := boolVal(f.Data, "private_target"); private {
		ref.reach = core.Reachability{Level: core.ReachInternalOnly, Verified: true, Sources: []string{"l0_http_recon"}}
	}
	return ref
}

func (r webOriginRef) hostPort() string { return fmt.Sprintf("%s:%d", r.host, r.port) }

// finding builds the fields shared by every web exposure finding. suffix keeps the asset ID unique per origin.
func (r webOriginRef) finding(eval core.EvalContext, ruleID, kind, suffix, location string) core.Finding {
	now := evalNow(eval)
	assetID := fmt.Sprintf("%s:%s:%s", r.targetID, kind, r.hostPort())
	if suffix != "" {
		assetID += ":" + suffix
	}
	if location == "" {
		location = r.origin
	}
	return core.Finding{
		RuleID: ruleID,
		Module: ModuleID,
		Impact: core.ImpactDataExposure,
		Asset: core.Asset{
			Type:     "http_endpoint",
			ID:       assetID,
			Name:     r.hostPort(),
			Host:     r.targetID,
			Location: location,
			Scope:    core.AssetScopeHost,
		},
		Reachability: r.reach,
		Status:       core.StatusNew,
		FirstSeenAt:  now,
		LastSeenAt:   now,
	}
}

func (r webOriginRef) evidence(mitre []string, extra map[string]any) map[string]any {
	ev := map[string]any{
		"zt_law": string(core.LawZT05), "host": r.host, "port": r.port, "origin": r.origin, "mitre_techniques": mitre,
	}
	for k, v := range extra {
		ev[k] = v
	}
	return ev
}

// recordsVal reads a list of objects stored in a fact, before or after a JSON round trip.
func recordsVal(m map[string]any, key string) []map[string]any {
	var out []map[string]any
	switch v := m[key].(type) {
	case []map[string]any:
		return v
	case []any:
		for _, item := range v {
			if rec, ok := item.(map[string]any); ok {
				out = append(out, rec)
			}
		}
	}
	return out
}

func maxSeverity(a, b core.RiskLevel) core.RiskLevel {
	if b.Weight() > a.Weight() {
		return b
	}
	return a
}

// ---------------------------------------------------------------------------
// l0.source_map_exposed
// ---------------------------------------------------------------------------

func evaluateL0SourceMapExposed(eval core.EvalContext) ([]core.Finding, error) {
	var findings []core.Finding
	for _, f := range eval.FactsOfKind(core.FactKindL0WebBundles) {
		ref := webOriginOf(f)
		var mapPaths, examples []string
		var records []map[string]any
		sources, firstParty, private := 0, 0, 0
		withContent, absolute, unknown := false, false, false
		for _, m := range recordsVal(f.Data, "source_maps") {
			own, _ := intVal(m, "first_party_source_count")
			total, _ := intVal(m, "source_count")
			// Maps of published open-source libraries disclose nothing about the site.
			if own == 0 && total >= 0 {
				continue
			}
			unknown = unknown || total < 0
			if total > 0 {
				sources += total
			}
			firstParty += own
			n, _ := intVal(m, "private_module_count")
			private += n
			content, _ := boolVal(m, "sources_content")
			withContent = withContent || content
			abs, _ := boolVal(m, "absolute_build_paths")
			absolute = absolute || abs
			mapPaths = append(mapPaths, strVal(m, "map_path"))
			for _, s := range strSliceVal(m, "source_path_examples") {
				if len(examples) < 8 {
					examples = append(examples, s)
				}
			}
			records = append(records, m)
		}
		if len(records) == 0 {
			continue
		}

		severity, detail := core.RiskLow, "module names and file structure"
		if withContent {
			severity, detail = core.RiskMedium, "the original source code"
		}
		sourceText := strconv.Itoa(sources)
		if sources == 0 && unknown {
			sourceText = "Unknown"
		}

		finding := ref.finding(eval, RuleL0SourceMapExposed, "source_map", "", "")
		finding.Severity = severity
		finding.Title = fmt.Sprintf("%s served publicly on %s", plural(len(records), "source map", "source maps"), ref.hostPort())
		finding.Remediation = core.RemediationPlan{TemplateID: remediation.TemplateReconRemoveSourceMaps}
		finding.Explanation = fmt.Sprintf("%s on %s: contains %s (%s sources, %d from this project, %d with an admin or internal module name). Autonomous attackers read source maps first to recover routes, roles, and API calls.",
			strings.Join(limitStrings(mapPaths, 4), ", "), ref.hostPort(), detail, sourceText, firstParty, private)
		finding.SetEvidence(ref.evidence([]string{"T1594"}, map[string]any{
			"source_maps":              records,
			"sources_content":          withContent,
			"source_count":             sources,
			"first_party_source_count": firstParty,
			"private_module_count":     private,
			"absolute_build_paths":     absolute,
			"source_path_examples":     examples,
			"bundler":                  strVal(f.Data, "bundler"),
		}))
		finding.EnsureFingerprint(ref.targetID + "|" + ref.hostPort())
		findings = append(findings, finding)
	}
	sortFindingsByRuleAsset(findings)
	return findings, nil
}

// ---------------------------------------------------------------------------
// l0.bundle_secret and l0.bundle_public_key
// ---------------------------------------------------------------------------

func secretSeverity(raw string) core.RiskLevel {
	switch sev := core.RiskLevel(raw); sev {
	case core.RiskCritical, core.RiskHigh, core.RiskMedium:
		return sev
	default:
		return core.RiskHigh
	}
}

// keyLocations formats locations as "path @offset" or "map (module) @offset".
func keyLocations(data map[string]any) []string {
	var out []string
	for _, l := range recordsVal(data, "locations") {
		p, off := strVal(l, "path"), 0
		if n, ok := intVal(l, "offset"); ok {
			off = n
		}
		if module := strVal(l, "source_module"); module != "" {
			p = fmt.Sprintf("%s (%s)", p, module)
		}
		out = append(out, fmt.Sprintf("%s @%d", p, off))
	}
	return out
}

func evaluateL0BundleSecret(eval core.EvalContext) ([]core.Finding, error) {
	var findings []core.Finding
	seen := make(map[string]bool)
	for _, f := range eval.FactsOfKind(core.FactKindL0BundleKey) {
		fp := strVal(f.Data, "key_fingerprint")
		if strVal(f.Data, "class") != "secret" || len(fp) < 16 {
			continue
		}
		ref := webOriginOf(f)
		dedup := ref.targetID + "|" + ref.hostPort() + "|" + fp
		if seen[dedup] {
			continue
		}
		seen[dedup] = true

		kind := strVal(f.Data, "key_kind")
		label, _ := remediation.WebKeyLabel(kind)
		locations := keyLocations(f.Data)
		where := "browser code"
		if len(locations) > 0 {
			where = locations[0]
		}
		name := strVal(f.Data, "key_name")
		named := ""
		if name != "" {
			named = " assigned to " + name
		}

		finding := ref.finding(eval, RuleL0BundleSecret, "bundle_secret", fp[:12], strings.TrimSuffix(ref.origin, "/"))
		finding.Severity = secretSeverity(strVal(f.Data, "severity"))
		finding.Title = fmt.Sprintf("%s in public browser code on %s", capitalize(label), ref.hostPort())
		finding.AttackPath = []string{
			"download the page scripts from " + ref.hostPort(),
			"extract the " + label,
			"use it against the provider or backend directly",
		}
		finding.Remediation = core.RemediationPlan{TemplateID: remediation.TemplateReconRotateBundleKey}
		finding.Explanation = fmt.Sprintf("%s%s was found at %s on %s. Anyone who can open the site can read it. Location, name, and SHA-256 fingerprint are recorded; the value is not.",
			capitalize(label), named, where, ref.hostPort())
		finding.SetEvidence(ref.evidence([]string{"T1552.001", "T1594"}, map[string]any{
			"key_kind":        kind,
			"key_name":        name,
			"key_fingerprint": fp,
			"key_locations":   locations,
		}))
		finding.EnsureFingerprint(dedup)
		findings = append(findings, finding)
	}
	sortFindingsByRuleAsset(findings)
	return findings, nil
}

// evaluateL0BundlePublicKey names the keys that are made for browsers when their owner has to set limits for them.
func evaluateL0BundlePublicKey(eval core.EvalContext) ([]core.Finding, error) {
	type group struct {
		ref     webOriginRef
		kinds   map[string]bool
		records []map[string]any
		seen    map[string]bool
	}
	groups := make(map[string]*group)
	var order []string
	for _, f := range eval.FactsOfKind(core.FactKindL0BundleKey) {
		kind, fp := strVal(f.Data, "key_kind"), strVal(f.Data, "key_fingerprint")
		if _, known := remediation.WebKeyLabel(kind); strVal(f.Data, "class") != "public" || !known {
			continue
		}
		ref := webOriginOf(f)
		id := ref.targetID + "|" + ref.hostPort()
		g, ok := groups[id]
		if !ok {
			g = &group{ref: ref, kinds: make(map[string]bool), seen: make(map[string]bool)}
			groups[id] = g
			order = append(order, id)
		}
		if g.seen[fp] {
			continue
		}
		g.seen[fp] = true
		g.kinds[kind] = true
		if len(g.records) < 24 {
			g.records = append(g.records, map[string]any{
				"key_kind": kind, "key_name": strVal(f.Data, "key_name"), "key_fingerprint": fp,
				"key_locations": limitStrings(keyLocations(f.Data), 2),
			})
		}
	}

	findings := make([]core.Finding, 0, len(order))
	for _, id := range order {
		g := groups[id]
		kinds := make([]string, 0, len(g.kinds))
		for k := range g.kinds {
			kinds = append(kinds, k)
		}
		sort.Strings(kinds)
		labels := make([]string, 0, len(kinds))
		for _, k := range kinds {
			label, _ := remediation.WebKeyLabel(k)
			labels = append(labels, label)
		}

		finding := g.ref.finding(eval, RuleL0BundlePublicKey, "bundle_public_key", "", "")
		finding.Severity = core.RiskRecon
		finding.Impact = core.ImpactLow
		finding.Title = fmt.Sprintf("%s in browser code on %s", plural(len(g.seen), "client key", "client keys"), g.ref.hostPort())
		finding.Remediation = core.RemediationPlan{TemplateID: remediation.TemplateReconRestrictPublicKey}
		finding.Explanation = fmt.Sprintf("Browser code on %s contains %s. Every visitor receives them. What they allow depends on the limits set at the provider.", g.ref.hostPort(), strings.Join(labels, ", "))
		finding.SetEvidence(g.ref.evidence([]string{"T1594"}, map[string]any{"client_keys": g.records, "client_key_count": len(g.seen)}))
		finding.EnsureFingerprint(id)
		findings = append(findings, finding)
	}
	sortFindingsByRuleAsset(findings)
	return findings, nil
}

// ---------------------------------------------------------------------------
// l0.config_endpoint_exposed
// ---------------------------------------------------------------------------

func evaluateL0ConfigEndpointExposed(eval core.EvalContext) ([]core.Finding, error) {
	var findings []core.Finding
	for _, f := range eval.FactsOfKind(core.FactKindL0ConfigEndpoint) {
		keys := recordsVal(f.Data, "keys_found")
		addresses := strSliceVal(f.Data, "internal_addresses")
		if len(keys) == 0 && len(addresses) == 0 {
			continue
		}
		ref := webOriginOf(f)
		cfgPath := strVal(f.Data, "config_path")

		severity := core.RiskLow
		var parts, labels []string
		for _, k := range keys {
			severity = maxSeverity(severity, secretSeverity(strVal(k, "severity")))
			label, _ := remediation.WebKeyLabel(strVal(k, "key_kind"))
			labels = append(labels, label)
		}
		if len(labels) > 0 {
			parts = append(parts, strings.Join(limitStrings(labels, 4), ", "))
		}
		if len(addresses) > 0 {
			parts = append(parts, fmt.Sprintf("internal addresses (%s)", strings.Join(limitStrings(addresses, 4), ", ")))
		}

		finding := ref.finding(eval, RuleL0ConfigEndpointExposed, "config_endpoint", cfgPath, strings.TrimSuffix(ref.origin, "/")+cfgPath)
		finding.Severity = severity
		what := "internal addresses"
		if len(keys) > 0 {
			what = "a secret"
		}
		finding.Title = fmt.Sprintf("Public runtime config %s exposes %s on %s", path.Base(cfgPath), what, ref.hostPort())
		finding.Remediation = core.RemediationPlan{TemplateID: remediation.TemplateReconCleanRuntimeConfig}
		finding.Explanation = fmt.Sprintf("%s on %s returns %s without authentication. Autonomous attackers request runtime config files before calling any API.",
			cfgPath, ref.hostPort(), strings.Join(parts, " and "))
		mitre := []string{"T1594"}
		if len(keys) > 0 {
			mitre = []string{"T1552.001", "T1594"}
		}
		if len(addresses) > 0 {
			mitre = append(mitre, "T1590.005")
		}
		finding.SetEvidence(ref.evidence(mitre, map[string]any{
			"config_path": cfgPath, "keys_found": keys, "internal_addresses": addresses,
		}))
		finding.EnsureFingerprint(ref.targetID + "|" + ref.hostPort() + "|" + cfgPath)
		findings = append(findings, finding)
	}
	sortFindingsByRuleAsset(findings)
	return findings, nil
}

// ---------------------------------------------------------------------------
// l0.error_page_disclosure
// ---------------------------------------------------------------------------

func evaluateL0ErrorPageDisclosure(eval core.EvalContext) ([]core.Finding, error) {
	var findings []core.Finding
	for _, f := range eval.FactsOfKind(core.FactKindL0ErrorPage) {
		ref := webOriginOf(f)
		kind, framework := strVal(f.Data, "disclosure"), strVal(f.Data, "framework")
		frameworkLabel := remediation.WebFrameworkName(framework)
		probes := strSliceVal(f.Data, "probes")
		paths := strSliceVal(f.Data, "file_path_examples")
		status, _ := intVal(f.Data, "http_status")
		frames, _ := intVal(f.Data, "stack_frame_count")
		interactive, _ := boolVal(f.Data, "interactive_console")

		var severity core.RiskLevel
		var title, detail string
		switch kind {
		case "debug_page":
			severity = core.RiskHigh
			title = fmt.Sprintf("%s debug page is public on %s", frameworkLabel, ref.hostPort())
			detail = "a debug page with internal settings or source lines"
			if interactive {
				detail = "a debug page with an interactive console"
			}
		case "stack_trace":
			severity = core.RiskMedium
			title = fmt.Sprintf("%s stack trace returned to visitors on %s", frameworkLabel, ref.hostPort())
			detail = fmt.Sprintf("a stack trace (%s)", plural(frames, "frame", "frames"))
		case "version_banner":
			severity = core.RiskLow
			title = fmt.Sprintf("%s error page discloses its version on %s", frameworkLabel, ref.hostPort())
			detail = "the framework and runtime version"
		case "path_disclosure":
			severity = core.RiskLow
			title = fmt.Sprintf("Error page discloses a server path on %s", ref.hostPort())
			detail = "an absolute server path"
		default:
			continue
		}
		pathText := ""
		if len(paths) > 0 {
			pathText = " Example path: " + paths[0] + "."
		}

		finding := ref.finding(eval, RuleL0ErrorPageDisclosure, "error_page", kind+":"+framework, "")
		finding.Severity = severity
		finding.Title = title
		finding.Remediation = core.RemediationPlan{TemplateID: remediation.TemplateReconDisableDebugErrors}
		finding.Explanation = fmt.Sprintf("An ordinary request (%s) to %s returned HTTP %d with %s.%s Error details tell an attacker the framework, its version, and the file layout.",
			strings.ReplaceAll(strings.Join(probes, ", "), "_", " "), ref.hostPort(), status, detail, pathText)
		finding.SetEvidence(ref.evidence([]string{"T1592.002", "T1594"}, map[string]any{
			"disclosure": kind, "framework": framework, "probes": probes, "http_status": status,
			"stack_frame_count": frames, "file_path_examples": paths, "interactive_console": interactive,
		}))
		finding.EnsureFingerprint(ref.targetID + "|" + ref.hostPort() + "|" + kind + "|" + framework)
		findings = append(findings, finding)
	}
	sortFindingsByRuleAsset(findings)
	return findings, nil
}

// ---------------------------------------------------------------------------
// l0.bundle_api_inventory
// ---------------------------------------------------------------------------

func evaluateL0BundleAPIInventory(eval core.EvalContext) ([]core.Finding, error) {
	var findings []core.Finding
	for _, f := range eval.FactsOfKind(core.FactKindL0WebBundles) {
		total, _ := intVal(f.Data, "api_path_count")
		admin, _ := intVal(f.Data, "admin_path_count")
		hosts, _ := intVal(f.Data, "internal_hostname_count")
		if total < minInventoryAPIPaths && admin == 0 && hosts == 0 {
			continue
		}
		ref := webOriginOf(f)
		finding := ref.finding(eval, RuleL0BundleAPIInventory, "bundle_api", "", "")
		finding.Severity = core.RiskRecon
		finding.Impact = core.ImpactLow
		finding.Title = fmt.Sprintf("Browser code lists %s on %s", plural(total, "API path", "API paths"), ref.hostPort())
		if total == 0 {
			finding.Title = fmt.Sprintf("Browser code names %s on %s", plural(hosts, "internal host", "internal hosts"), ref.hostPort())
		}
		finding.Remediation = core.RemediationPlan{TemplateID: remediation.TemplateReconReviewAPIDisclosure}
		finding.Explanation = fmt.Sprintf("Scripts on %s name %s (%d with an admin or internal segment) and %s. An attacker can call them without enumerating.",
			ref.hostPort(), plural(total, "distinct API or admin path", "distinct API or admin paths"), admin, plural(hosts, "internal host name", "internal host names"))
		finding.SetEvidence(ref.evidence([]string{"T1594"}, map[string]any{
			"api_path_count":          total,
			"admin_path_count":        admin,
			"internal_hostname_count": hosts,
			"api_path_examples":       strSliceVal(f.Data, "api_path_examples"),
			"admin_path_examples":     strSliceVal(f.Data, "admin_path_examples"),
			"internal_hostnames":      strSliceVal(f.Data, "internal_hostnames"),
		}))
		finding.EnsureFingerprint(ref.targetID + "|" + ref.hostPort())
		findings = append(findings, finding)
	}
	sortFindingsByRuleAsset(findings)
	return findings, nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func limitStrings(in []string, n int) []string {
	if len(in) > n {
		return in[:n]
	}
	return in
}
