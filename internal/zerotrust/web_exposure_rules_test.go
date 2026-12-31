package zerotrust_test

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/ui"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
	"github.com/Link2theWorld/kyuu/internal/ztv2"
)

func webFact(kind, key string, data map[string]any) core.Fact {
	base := map[string]any{
		"host": "shop.example.test", "port": 443, "origin": "https://shop.example.test", "private_target": false, "vantage": core.VantageExternal,
	}
	for k, v := range data {
		base[k] = v
	}
	return core.NewFact(core.CollectorTargetL0, "edge-01", kind, key, base)
}

func bundleKeyFact(kind, class, severity string, n int) core.Fact {
	fp := strings.Repeat(fmt.Sprintf("%02x", n), 32)
	return webFact(core.FactKindL0BundleKey, "shop:"+kind+":"+fp[:16], map[string]any{
		"key_kind": kind, "key_name": "apiKey", "class": class, "severity": severity, "key_fingerprint": fp,
		"locations":      []map[string]any{{"path": "/assets/index.js.map", "offset": 120, "source_module": "src/pay.ts"}, {"path": "/assets/index.js", "offset": 4410}},
		"location_count": 2,
	})
}

// roundTrip returns facts the way they come back from the state database.
func roundTrip(t *testing.T, facts []core.Fact) []core.Fact {
	t.Helper()
	raw, err := json.Marshal(facts)
	if err != nil {
		t.Fatal(err)
	}
	var out []core.Fact
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// notesByRule returns the codes of the notes in the plans. What these rules find is changed in code or at a provider, so
// there are no commands.
func notesByRule(t *testing.T, findings []core.Finding) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, f := range remediation.AttachRemediations(nil, findings, nil) {
		if len(f.Remediation.Commands) > 0 {
			t.Errorf("%s has commands: %v", f.RuleID, f.Remediation.Commands)
		}
		for _, n := range f.Remediation.Before {
			if err := ui.ValidateCopy(n.Text); err != nil {
				t.Errorf("%s: %q: %v", f.RuleID, n.Text, err)
			}
			out[f.RuleID] = strings.TrimSpace(out[f.RuleID] + " " + n.Code)
		}
	}
	return out
}

func TestWebExposureRulesAndMonotonicity(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	vulnerable := []core.Fact{
		webFact(core.FactKindL0WebBundles, "shop:443", map[string]any{
			"status": "assessed", "bundler": "vite", "bundles_scanned": 3,
			"source_maps": []map[string]any{
				{"map_path": "/assets/index.js.map", "source_count": 12, "sources_content": true, "first_party_source_count": 7,
					"private_module_count": 1, "absolute_build_paths": false, "source_path_examples": []string{"src/admin/Users.tsx"}},
				{"map_path": "/js/jquery.min.js.map", "source_count": 1, "sources_content": true, "first_party_source_count": 0},
			},
			"api_path_count": 14, "admin_path_count": 1, "internal_hostname_count": 1,
			"api_path_examples": []string{"/api/v1/users/{}"}, "admin_path_examples": []string{"/api/admin/users"},
			"internal_hostnames": []string{"billing.svc.cluster.local"},
		}),
		bundleKeyFact("stripe_api_key", "secret", "CRITICAL", 1),
		bundleKeyFact("gemini_api_key", "secret", "HIGH", 2),
		bundleKeyFact("sentry_dsn", "public", "", 3),
		bundleKeyFact("firebase_web_api_key", "public", "", 4),
		webFact(core.FactKindL0ConfigEndpoint, "shop:443:/config.json", map[string]any{
			"config_path": "/config.json", "keys_found": []map[string]any{}, "internal_addresses": []string{"10.0.4.12"},
		}),
		webFact(core.FactKindL0ConfigEndpoint, "shop:443:/env.js", map[string]any{
			"config_path": "/env.js", "internal_addresses": []string{},
			"keys_found": []map[string]any{{"key_kind": "aws_secret_key", "key_name": "AWS_SECRET", "severity": "CRITICAL", "key_fingerprint": strings.Repeat("ab", 32), "offset": 9}},
		}),
		webFact(core.FactKindL0ErrorPage, "shop:443:debug_page:django", map[string]any{
			"disclosure": "debug_page", "framework": "django", "http_status": 404, "stack_frame_count": 0,
			"file_path_examples": []string{}, "probes": []string{"nonexistent_path"}, "interactive_console": false,
		}),
		webFact(core.FactKindL0ErrorPage, "shop:443:path_disclosure:unknown", map[string]any{
			"disclosure": "path_disclosure", "framework": "unknown", "http_status": 500, "stack_frame_count": 0,
			"file_path_examples": []string{"/var/www/shop/home.php"}, "probes": []string{"malformed_query"}, "interactive_console": false,
		}),
	}
	want := map[string][]core.RiskLevel{
		zerotrust.RuleL0SourceMapExposed:      {core.RiskMedium},
		zerotrust.RuleL0BundleSecret:          {core.RiskCritical, core.RiskHigh},
		zerotrust.RuleL0BundlePublicKey:       {core.RiskRecon},
		zerotrust.RuleL0ConfigEndpointExposed: {core.RiskLow, core.RiskCritical},
		zerotrust.RuleL0ErrorPageDisclosure:   {core.RiskHigh, core.RiskLow},
		zerotrust.RuleL0BundleAPIInventory:    {core.RiskRecon},
	}
	wantPlans := map[string]string{
		zerotrust.RuleL0SourceMapExposed:      "maps_off maps_upload refuse_at_server clear_cache",
		zerotrust.RuleL0BundleSecret:          "web_key_out web_key_prefix web_key_new clear_cache web_key_out web_key_prefix web_key_new clear_cache",
		zerotrust.RuleL0BundlePublicKey:       "web_key_firebase web_key_limit",
		zerotrust.RuleL0ConfigEndpointExposed: "config_addresses clear_cache web_key_out web_key_new clear_cache",
		zerotrust.RuleL0ErrorPageDisclosure:   "errors_off errors_seen errors_off_any",
		zerotrust.RuleL0BundleAPIInventory:    "paths_login names_out",
	}
	for name, facts := range map[string][]core.Fact{"in memory": vulnerable, "from the database": roundTrip(t, vulnerable)} {
		t.Run(name, func(t *testing.T) {
			findings := evaluateAll(t, facts, now)
			got := map[string][]core.RiskLevel{}
			fingerprints := map[string]bool{}
			for _, f := range findings {
				got[f.RuleID] = append(got[f.RuleID], f.Severity)
				if f.Fingerprint == "" || fingerprints[f.Fingerprint] {
					t.Errorf("%s: fingerprint %q is empty or repeated", f.RuleID, f.Fingerprint)
				}
				fingerprints[f.Fingerprint] = true
				if err := core.ValidateEvidence(f.Evidence); err != nil {
					t.Errorf("%s: %v", f.RuleID, err)
				}
				for _, text := range []string{f.Title, f.Explanation} {
					if err := ui.ValidateCopy(text); err != nil {
						t.Errorf("%s: %q: %v", f.RuleID, text, err)
					}
				}
				if f.Evidence["zt_law"] != string(core.LawZT05) || f.Evidence["mitre_techniques"] == nil {
					t.Errorf("%s evidence = %+v", f.RuleID, f.Evidence)
				}
			}
			for rule, severities := range want {
				if fmt.Sprint(got[rule]) != fmt.Sprint(severities) {
					t.Errorf("%s severities = %v, want %v", rule, got[rule], severities)
				}
			}
			if len(got) != len(want) {
				t.Errorf("rules = %v", got)
			}
			if plans := notesByRule(t, findings); !maps.Equal(plans, wantPlans) {
				t.Errorf("plans = %v", plans)
			}
		})
	}

	vulnEval := core.NewEvalContext(vulnerable, nil, now)
	findings := evaluateAll(t, vulnerable, now)
	fixed := []core.Fact{webFact(core.FactKindL0WebBundles, "shop:443", map[string]any{
		"status": "assessed", "bundles_scanned": 3, "source_maps": []map[string]any{},
		"api_path_count": 9, "admin_path_count": 0, "internal_hostname_count": 0,
	})}
	fixedFindings := evaluateAll(t, fixed, now)
	if len(fixedFindings) != 0 {
		t.Fatalf("fixed site has findings: %v", ruleAssets(fixedFindings))
	}
	before := zeroTrustBoth(vulnEval, findings)
	for name, after := range zeroTrustBoth(core.NewEvalContext(fixed, nil, now), fixedFindings) {
		law := lawByID(t, after, core.LawZT05)
		if law.Status != core.ZTPass || law.ResolvedScore() != 100 {
			t.Errorf("%s ZT-05 after the fix = (%s, %d)", name, law.Status, law.ResolvedScore())
		}
		if after.Score <= before[name].Score {
			t.Errorf("%s total score %d -> %d after the fix", name, before[name].Score, after.Score)
		}
	}
}

// Informational findings must not change any score.
func TestWebExposureInformationalFindingsDoNotDeduct(t *testing.T) {
	now := time.Now()
	clean := webFact(core.FactKindL0WebBundles, "shop:443", map[string]any{"status": "assessed"})
	noisy := webFact(core.FactKindL0WebBundles, "shop:443", map[string]any{"status": "assessed", "api_path_count": 40, "admin_path_count": 3})
	a := []core.Fact{clean}
	b := []core.Fact{noisy, bundleKeyFact("supabase_anon_key", "public", "", 7)}
	findings := evaluateAll(t, b, now)
	if len(findings) != 2 {
		t.Fatalf("findings = %v", ruleAssets(findings))
	}
	sa := ztv2.EvaluateAllLaws(context.Background(), core.NewEvalContext(a, nil, now), nil)
	sb := ztv2.EvaluateAllLaws(context.Background(), core.NewEvalContext(b, nil, now), findings)
	if sa.Score != sb.Score {
		t.Fatalf("score %d with informational findings, %d without", sb.Score, sa.Score)
	}
}

func TestWebExposureRulesStayQuiet(t *testing.T) {
	now := time.Now()
	for name, f := range map[string]core.Fact{
		"library maps only": webFact(core.FactKindL0WebBundles, "k", map[string]any{"status": "assessed",
			"source_maps": []map[string]any{{"map_path": "/js/jquery.min.js.map", "source_count": 1, "sources_content": true, "first_party_source_count": 0}}}),
		"few api paths":       webFact(core.FactKindL0WebBundles, "k", map[string]any{"status": "assessed", "api_path_count": 9}),
		"empty config":        webFact(core.FactKindL0ConfigEndpoint, "k", map[string]any{"config_path": "/config.js", "keys_found": []map[string]any{}, "internal_addresses": []string{}}),
		"unknown disclosure":  webFact(core.FactKindL0ErrorPage, "k", map[string]any{"disclosure": "other", "framework": "x"}),
		"key without a class": webFact(core.FactKindL0BundleKey, "k", map[string]any{"key_kind": "x", "key_fingerprint": strings.Repeat("a", 64)}),
		// They only tell the provider which website it is.
		"a key for browsers": bundleKeyFact("stripe_publishable_key", "public", "", 5),
		"a Sentry DSN":       bundleKeyFact("sentry_dsn", "public", "", 6),
	} {
		if got := evaluateAll(t, []core.Fact{f}, now); len(got) != 0 {
			t.Errorf("%s: findings = %v", name, ruleAssets(got))
		}
	}
}

func TestWebExposurePrivateTargetIsInternalOnly(t *testing.T) {
	f := webFact(core.FactKindL0ErrorPage, "k", map[string]any{"disclosure": "stack_trace", "framework": "express", "private_target": true, "stack_frame_count": 4})
	got := evaluateAll(t, []core.Fact{f}, time.Now())
	if len(got) != 1 || got[0].Reachability.Level != core.ReachInternalOnly || got[0].Severity != core.RiskMedium {
		t.Fatalf("findings = %+v", got)
	}
}

func TestWebExposureInternalHostsOnly(t *testing.T) {
	f := webFact(core.FactKindL0WebBundles, "k", map[string]any{"status": "assessed", "internal_hostname_count": 2,
		"internal_hostnames": []string{"billing.svc.cluster.local", "cart.svc.cluster.local"}})
	got := evaluateAll(t, []core.Fact{f}, time.Now())
	if len(got) != 1 || !strings.HasPrefix(got[0].Title, "Browser code names 2 internal hosts on ") {
		t.Fatalf("findings = %+v", got)
	}
}

func TestWebExposureSourceMapWithoutSources(t *testing.T) {
	f := webFact(core.FactKindL0WebBundles, "k", map[string]any{"status": "assessed", "bundler": "vite",
		"source_maps": []map[string]any{{"map_path": "/a.js.map", "source_count": -1, "sources_content": false, "first_party_source_count": 0}}})
	got := evaluateAll(t, []core.Fact{f}, time.Now())
	if len(got) != 1 || got[0].Severity != core.RiskLow || !strings.Contains(got[0].Explanation, "Unknown sources") {
		t.Fatalf("findings = %+v", got)
	}
}
