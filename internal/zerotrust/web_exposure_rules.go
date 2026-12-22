package zerotrust

import (
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Public web bundle, source map, runtime config, and error page rule IDs.
const (
	RuleL0SourceMapExposed      = "l0.source_map_exposed"
	RuleL0BundleSecret          = "l0.bundle_secret"
	RuleL0BundlePublicKey       = "l0.bundle_public_key"
	RuleL0ConfigEndpointExposed = "l0.config_endpoint_exposed"
	RuleL0ErrorPageDisclosure   = "l0.error_page_disclosure"
	RuleL0BundleAPIInventory    = "l0.bundle_api_inventory"

	TemplateReconRemoveSourceMaps    = "RECON-02/remove-public-source-maps"
	TemplateReconRotateBundleKey     = "RECON-03/rotate-bundle-key"
	TemplateReconRestrictPublicKey   = "RECON-04/restrict-public-key"
	TemplateReconCleanRuntimeConfig  = "RECON-05/clean-runtime-config"
	TemplateReconDisableDebugErrors  = "RECON-06/disable-debug-errors"
	TemplateReconReviewAPIDisclosure = "RECON-07/review-api-disclosure"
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

func (r webOriginRef) params(extra ...string) map[string]string {
	p := map[string]string{"host": r.host, "port": strconv.Itoa(r.port)}
	for i := 0; i+1 < len(extra); i += 2 {
		if extra[i+1] != "" {
			p[extra[i]] = extra[i+1]
		}
	}
	return p
}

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
		bundler := strVal(f.Data, "bundler")
		sourceText := strconv.Itoa(sources)
		if sources == 0 && unknown {
			sourceText = "Unknown"
		}

		finding := ref.finding(eval, RuleL0SourceMapExposed, "source_map", "", "")
		finding.Severity = severity
		finding.Title = fmt.Sprintf("%s served publicly on %s", plural(len(records), "source map", "source maps"), ref.hostPort())
		finding.Remediation = core.RemediationPlan{
			TemplateID: TemplateReconRemoveSourceMaps,
			Params:     ref.params("bundler", bundler),
			Commands:   sourceMapCommands(bundler),
			Notes: "Turn off source maps in the production build, or generate hidden maps, upload them to the error tracker, and delete the .map files before deployment. " +
				"Hidden maps still need to be deleted: they are served at <bundle>.map. Purge the CDN cache after the next deployment.",
		}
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
			"bundler":                  bundler,
		}))
		finding.EnsureFingerprint(ref.targetID + "|" + ref.hostPort())
		findings = append(findings, finding)
	}
	sortFindingsByRuleAsset(findings)
	return findings, nil
}

// sourceMapCommands returns the build settings for the detected bundler, or for the common ones when unknown.
// Option names were checked against the vendor documentation in 2026-12.
func sourceMapCommands(bundler string) []string {
	settings := map[string]string{
		"vite":             "vite.config: build: { sourcemap: false }   # or 'hidden' with upload and delete",
		"webpack":          "webpack.config.js: devtool: false   # or 'hidden-source-map' with upload and delete",
		"next":             "next.config.js: productionBrowserSourceMaps: false",
		"angular":          "angular.json, production configuration: \"sourceMap\": false   # or { \"scripts\": true, \"hidden\": true } with upload and delete",
		"create-react-app": "GENERATE_SOURCEMAP=false npm run build",
		"nuxt":             "nuxt.config: sourcemap: { client: false }",
		"rollup":           "rollup.config.js: output: { sourcemap: false }   # or 'hidden' with upload and delete",
		"esbuild":          "esbuild: omit --sourcemap   # or --sourcemap=external with upload and delete",
		"parcel":           "parcel build --no-source-maps",
	}
	order := []string{"vite", "webpack", "next", "angular", "create-react-app", "nuxt", "rollup", "esbuild", "parcel"}
	var out []string
	if s, ok := settings[bundler]; ok {
		out = append(out, s)
	} else {
		for _, b := range order {
			out = append(out, settings[b])
		}
	}
	return append(out,
		"Sentry bundler plugin: sourcemaps: { delete: true }   # uploads the maps, then removes them from the build output",
		"find <build-output> -name '*.map' -delete",
		"location ~ \\.map$ { return 404; }   # nginx",
	)
}

// ---------------------------------------------------------------------------
// l0.bundle_secret and l0.bundle_public_key
// ---------------------------------------------------------------------------

// bundleSecretKind describes one kind of secret and how to revoke it. The table is a list, not a map keyed by
// kind: `kyuu audit` reads "..._api_key": "text" in a source file as a hardcoded credential.
type bundleSecretKind struct{ kind, label, revoke string }

var bundleSecretKinds = []bundleSecretKind{
	{"supabase_service_role_key", "Supabase service_role key", "Supabase dashboard > Project Settings > API Keys: create a new secret key, switch server code to it, then disable the legacy service_role key. It bypasses Row Level Security."},
	{"supabase_secret_key", "Supabase secret key", "Supabase dashboard > Project Settings > API Keys: create a new secret key, then delete the exposed one. It bypasses Row Level Security."},
	{"stripe_api_key", "Stripe or Clerk secret key", "Stripe dashboard > Developers > API keys: roll the key. For Clerk, rotate the secret key under API keys."},
	{"ai_api_key", "AI provider API key", ""},
	{"gemini_api_key", "Gemini API key", "Google Cloud console > APIs & Services > Credentials: delete the key and call the Gemini API from a server route."},
	{"aws_access_key", "AWS access key ID", "aws iam update-access-key --access-key-id <id> --status Inactive   # then review CloudTrail for its use and delete it"},
	{"aws_secret_key", "AWS secret access key", "aws iam update-access-key --access-key-id <id> --status Inactive   # then review CloudTrail for its use and delete it"},
	{"pem_private_key", "private key", "Generate a new key pair, replace every certificate or trust entry that uses the old public key, and revoke the old one."},
	{"database_connection_uri", "database connection string", "Change the database password and restrict the database port to application hosts."},
	{"github_token", "GitHub token", "GitHub > Settings > Developer settings: revoke the token, then review the security log for its use."},
	{"gitlab_token", "GitLab token", ""},
	{"npm_token", "npm token", ""},
	{"slack_token", "Slack token or webhook", ""},
	{"sendgrid_api_key", "SendGrid API key", ""},
	{"google_oauth_client_secret", "Google OAuth client secret", ""},
	{"posthog_personal_api_key", "PostHog personal API key", ""},
	{"mapbox_secret_token", "Mapbox secret token", ""},
	{"recaptcha_secret_key", "reCAPTCHA secret key", ""},
	{"hardcoded_password", "hardcoded password", "Change the password and move the check to the server: a comparison in browser code can be read and skipped."},
	{"long_lived_jwt_secret", "JWT signing secret", ""},
	{"static_secret", "hardcoded secret", ""},
	{"api_secret", "API secret", ""},
}

func bundleSecretKindOf(kind string) bundleSecretKind {
	for _, k := range bundleSecretKinds {
		if k.kind == kind {
			return k
		}
	}
	return bundleSecretKind{kind: kind, label: strings.ReplaceAll(kind, "_", " ")}
}

func bundleSecretLabel(kind string) string { return bundleSecretKindOf(kind).label }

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
		label := bundleSecretLabel(kind)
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
		finding.Remediation = core.RemediationPlan{
			TemplateID: TemplateReconRotateBundleKey,
			Params:     ref.params("key_kind", kind),
			Commands:   bundleSecretCommands(kind),
			Notes: "Revoke and reissue the key first: it stays usable from every cached copy of the bundle. Then move the call that needs it to a server route, " +
				"remove the build variable from the client bundle (prefixes such as VITE_, NEXT_PUBLIC_, REACT_APP_, and NUXT_PUBLIC_ inline values into browser code), rebuild, and purge the CDN cache.",
		}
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

func bundleSecretCommands(kind string) []string {
	if c := bundleSecretKindOf(kind).revoke; c != "" {
		return []string{c}
	}
	return []string{"Revoke the key in the provider console and issue a new one that is only read by server code."}
}

// publicKeyKind states the restriction to check for keys that are public by design.
type publicKeyKind struct{ kind, label, check string }

var publicKeyKinds = []publicKeyKind{
	{"stripe_publishable_key", "Stripe publishable key", "Limit the rate of server routes that create payments: publishable keys are used for card testing."},
	{"clerk_publishable_key", "Clerk publishable key", "Check the allowed origins and redirect URLs of the Clerk instance."},
	{"firebase_web_api_key", "Firebase web API key", "Check Firebase Security Rules, App Check enforcement, and that the key's API restrictions exclude the Generative Language API."},
	{"google_maps_browser_key", "Google Maps browser key", "Check that the key has a Websites application restriction and an API restriction limited to the Maps APIs in use."},
	{"google_api_key", "Google API key", "Check the key's application restriction and API restriction, and that the Generative Language API is not in its allowlist."},
	{"sentry_dsn", "Sentry DSN", "Check inbound filters and rate limits of the Sentry project: anyone can submit events."},
	{"supabase_anon_key", "Supabase anon key", "Check that Row Level Security is enabled on every table in an exposed schema."},
	{"supabase_publishable_key", "Supabase publishable key", "Check that Row Level Security is enabled on every table in an exposed schema."},
	{"recaptcha_site_key", "reCAPTCHA site key", "Check that domain validation is on for the key in the reCAPTCHA admin console."},
	{"posthog_project_key", "PostHog project key", "Write-only event key. Check that no personal API key (phx_) is in the same build."},
	{"segment_write_key", "Segment write key", "Write-only event key. Check that destinations tolerate events sent by anyone."},
	{"mapbox_public_token", "Mapbox public token", "Check the URL restrictions of the token."},
	{"jwt", "JSON Web Token", "Check whose token it is, its scope, and its expiry. A user or service token does not belong in shared code."},
	{"unclassified_client_key", "Unclassified client key", "Check with the provider whether the key is meant for browsers. If it is not, treat it as a leaked secret."},
}

func publicKeyKindOf(kind string) publicKeyKind {
	for _, k := range publicKeyKinds {
		if k.kind == kind {
			return k
		}
	}
	return publicKeyKind{kind, strings.ReplaceAll(kind, "_", " "), "Check the restrictions of the key with its provider."}
}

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
		if strVal(f.Data, "class") != "public" {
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
		kind, fp := strVal(f.Data, "key_kind"), strVal(f.Data, "key_fingerprint")
		if g.seen[fp] {
			continue
		}
		g.seen[fp] = true
		g.kinds[kind] = true
		if len(g.records) < 24 {
			g.records = append(g.records, map[string]any{
				"key_kind": kind, "key_name": strVal(f.Data, "key_name"), "key_fingerprint": fp,
				"key_locations": limitStrings(keyLocations(f.Data), 2), "check": publicKeyKindOf(kind).check,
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
		checks := make([]string, 0, len(kinds))
		for _, k := range kinds {
			c := publicKeyKindOf(k)
			labels = append(labels, c.label)
			checks = append(checks, c.label+": "+c.check)
		}

		finding := g.ref.finding(eval, RuleL0BundlePublicKey, "bundle_public_key", "", "")
		finding.Severity = core.RiskRecon
		finding.Impact = core.ImpactLow
		finding.Title = fmt.Sprintf("%s in browser code on %s", plural(len(g.seen), "client key", "client keys"), g.ref.hostPort())
		finding.Remediation = core.RemediationPlan{
			TemplateID: TemplateReconRestrictPublicKey,
			Params:     g.ref.params(),
			Commands:   checks,
			Notes:      "These keys identify the site to a provider and are sent to every visitor. Access depends on the restrictions set at the provider.",
		}
		finding.Explanation = fmt.Sprintf("Browser code on %s contains %s. Every visitor receives them.", g.ref.hostPort(), strings.Join(labels, ", "))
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
			labels = append(labels, bundleSecretLabel(strVal(k, "key_kind")))
		}
		if len(labels) > 0 {
			parts = append(parts, strings.Join(limitStrings(labels, 4), ", "))
		}
		if len(addresses) > 0 {
			parts = append(parts, fmt.Sprintf("internal addresses (%s)", strings.Join(limitStrings(addresses, 4), ", ")))
		}

		notes := "Keep only values every visitor may see in the public runtime config. Move internal addresses behind a server route."
		commands := []string{"curl -s " + strings.TrimSuffix(ref.origin, "/") + cfgPath + "   # review every value in this file"}
		if len(keys) > 0 {
			notes = "Revoke and reissue the keys in this file, then keep only values every visitor may see in the public runtime config. Purge the CDN cache."
			for _, k := range keys {
				for _, c := range bundleSecretCommands(strVal(k, "key_kind")) {
					if !containsString(commands, c) {
						commands = append(commands, c)
					}
				}
			}
		}

		finding := ref.finding(eval, RuleL0ConfigEndpointExposed, "config_endpoint", cfgPath, strings.TrimSuffix(ref.origin, "/")+cfgPath)
		finding.Severity = severity
		what := "internal addresses"
		if len(keys) > 0 {
			what = "a secret"
		}
		finding.Title = fmt.Sprintf("Public runtime config %s exposes %s on %s", path.Base(cfgPath), what, ref.hostPort())
		finding.Remediation = core.RemediationPlan{
			TemplateID: TemplateReconCleanRuntimeConfig,
			Params:     ref.params("path", cfgPath),
			Commands:   commands,
			Notes:      notes,
		}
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
		frameworkLabel := frameworkName(framework)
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
		finding.Remediation = core.RemediationPlan{
			TemplateID: TemplateReconDisableDebugErrors,
			Params:     ref.params("framework", framework),
			Commands:   []string{debugErrorCommand(framework)},
			Notes:      "Turn off debug output in production, return one generic error page, and keep details in the server log.",
		}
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

func frameworkName(framework string) string {
	names := map[string]string{
		"django": "Django", "laravel": "Laravel", "symfony": "Symfony", "rails": "Rails", "spring": "Spring",
		"express": "Express", "node": "Node.js", "werkzeug": "Werkzeug", "flask": "Flask", "starlette": "Starlette",
		"python": "Python", "java": "Java", "php": "PHP", "ruby": "Ruby", "dotnet": ".NET", "aspnet": "ASP.NET",
		"aspnet_core": "ASP.NET Core", "go": "Go",
	}
	if n, ok := names[framework]; ok {
		return n
	}
	return "Application"
}

func debugErrorCommand(framework string) string {
	switch framework {
	case "django":
		return "settings.py: DEBUG = False, with ALLOWED_HOSTS set"
	case "laravel":
		return ".env: APP_ENV=production and APP_DEBUG=false, then php artisan config:cache"
	case "symfony":
		return ".env: APP_ENV=prod and APP_DEBUG=0, then php bin/console cache:clear"
	case "rails":
		return "RAILS_ENV=production, with config.consider_all_requests_local = false"
	case "spring":
		return "application.properties, Spring Boot 3 and earlier: server.error.include-stacktrace=never and server.error.include-message=never. Spring Boot 4: the matching spring.web.error properties"
	case "java":
		return "Set a custom error page and disable stack traces in the servlet container (Tomcat ErrorReportValve: showReport=\"false\" showServerInfo=\"false\")"
	case "express":
		return "NODE_ENV=production, with an error-handling middleware that sends a generic response"
	case "node":
		return "NODE_ENV=production, and do not send err.stack in responses"
	case "werkzeug", "flask":
		return "Run the application under a production WSGI server without debug=True, FLASK_DEBUG, or flask run --debug"
	case "starlette":
		return "Create the application with debug=False"
	case "aspnet":
		return "web.config: <customErrors mode=\"On\" /> and <compilation debug=\"false\" />"
	case "aspnet_core":
		return "ASPNETCORE_ENVIRONMENT=Production, with app.UseExceptionHandler(\"/Error\")"
	case "php":
		return "php.ini: display_errors = Off, log_errors = On"
	default:
		return "Turn off debug mode for the production environment and return a generic error page"
	}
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
		finding.Remediation = core.RemediationPlan{
			TemplateID: TemplateReconReviewAPIDisclosure,
			Params:     ref.params(),
			Commands: []string{
				"Check that every admin or internal path listed here enforces authorization on the server.",
				"Load admin screens from a separate build or a lazy chunk served only to signed-in staff.",
			},
			Notes: "Browser code cannot hide the API it calls. Server-side authorization on each listed path is the control; removing internal host names from the build reduces what an attacker learns.",
		}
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
