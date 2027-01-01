package anomaly

import (
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/tarpit"
)

func TestFromTarpitObservationClassifiesThreatsAndIgnoresBenign(t *testing.T) {
	now := time.Date(2026, 4, 20, 12, 0, 0, 0, time.UTC)

	t.Run("benign background probe is ignored", func(t *testing.T) {
		rec := tarpit.TelemetryRecord{
			ID:             "rec-benign",
			RecordedAt:     now,
			SourceIP:       "198.51.100.10",
			Method:         "GET",
			Path:           "/health",
			Classification: tarpit.LabelBackgroundProbe,
			AgentScore:     0,
			ScannerScore:   0,
			Headers:        map[string]string{"User-Agent": "Mozilla/5.0"},
		}
		if _, ok := FromTarpitObservation(rec, nil); ok {
			t.Fatalf("expected benign background_probe to be ignored")
		}
	})

	t.Run("ARTEX autonomous probe with exploit escalates to CRITICAL", func(t *testing.T) {
		rec := tarpit.TelemetryRecord{
			ID:             "rec-artex",
			RecordedAt:     now,
			SourceIP:       "203.0.113.42",
			Method:         "POST",
			Path:           "/graphql",
			BodySummary:    `{"query":"http://169.254.169.254/latest/meta-data/"}`,
			Classification: tarpit.LabelExperimentalAgentSuspected,
			AgentScore:     85,
			ScannerScore:   40,
			Signals:        []string{"artex_framework_ua", "artex_autonomous_probe", "sequential_discovery_chain"},
			Headers:        map[string]string{"User-Agent": "Artex-Agent/1.2", "Authorization": "Bearer secret-should-strip"},
		}
		ev, ok := FromTarpitObservation(rec, nil)
		if !ok {
			t.Fatalf("expected ARTEX observation to emit AnomalyEvent")
		}
		if ev.Category != CategoryArtexAgent {
			t.Fatalf("expected category %s, got %s", CategoryArtexAgent, ev.Category)
		}
		if ev.Severity != core.RiskCritical {
			t.Fatalf("expected CRITICAL severity, got %s", ev.Severity)
		}
		if ev.Confidence < 92 {
			t.Fatalf("expected confidence >= 92, got %d", ev.Confidence)
		}
		if ev.SourceIP != "203.0.113.42" || !ev.SourceVerified {
			t.Fatalf("unexpected source IP/verified: %q %v", ev.SourceIP, ev.SourceVerified)
		}
		if _, leaked := ev.Headers["Authorization"]; leaked {
			t.Fatalf("expected Authorization header to be stripped from sanitized subset")
		}
	})

	t.Run("exploit payload without ARTEX UA emits CategoryExploitAttempt", func(t *testing.T) {
		rec := tarpit.TelemetryRecord{
			ID:             "rec-exploit",
			RecordedAt:     now,
			SourceIP:       "203.0.113.55",
			Method:         "GET",
			Path:           "/api/v1/export?file=../../../../etc/passwd",
			Classification: tarpit.LabelBackgroundProbe,
			Headers:        map[string]string{"User-Agent": "curl/8.5"},
		}
		ev, ok := FromTarpitObservation(rec, nil)
		if !ok {
			t.Fatalf("expected exploit observation to emit AnomalyEvent")
		}
		if ev.Category != CategoryExploitAttempt || ev.Severity != core.RiskCritical {
			t.Fatalf("got %s/%s, want exploit_attempt/CRITICAL", ev.Category, ev.Severity)
		}
	})

	t.Run("distributed replay computes /24 source CIDR", func(t *testing.T) {
		rec := tarpit.TelemetryRecord{
			ID:             "rec-replay",
			RecordedAt:     now,
			SourceIP:       "198.51.100.77",
			Method:         "GET",
			Path:           "/v1/tokens/verify",
			Classification: tarpit.LabelAutomatedScanner,
			ScannerScore:   70,
			Signals:        []string{"distributed_replay"},
		}
		ev, ok := FromTarpitObservation(rec, nil)
		if !ok {
			t.Fatalf("expected distributed replay to emit AnomalyEvent")
		}
		if ev.Category != CategoryDistributedReplay {
			t.Fatalf("got category %s, want %s", ev.Category, CategoryDistributedReplay)
		}
		if ev.SourceCIDR != "198.51.100.0/24" {
			t.Fatalf("expected /24 CIDR, got %q", ev.SourceCIDR)
		}
	})

	t.Run("auth bruteforce burst emits CategoryAuthBruteForce", func(t *testing.T) {
		rec := tarpit.TelemetryRecord{
			ID:             "rec-brute",
			RecordedAt:     now,
			SourceIP:       "198.51.100.88",
			Method:         "POST",
			Path:           "/api/v1/auth/login",
			Classification: tarpit.LabelAutomatedScanner,
			ScannerScore:   55,
			Signals:        []string{"auth_bruteforce_burst"},
		}
		ev, ok := FromTarpitObservation(rec, nil)
		if !ok {
			t.Fatalf("expected auth bruteforce to emit AnomalyEvent")
		}
		if ev.Category != CategoryAuthBruteForce || ev.Severity != core.RiskHigh {
			t.Fatalf("got %s/%s, want auth_bruteforce/HIGH", ev.Category, ev.Severity)
		}
	})
}

func TestFromTrapEventInternalExternalAndExclusions(t *testing.T) {
	now := time.Date(2026, 4, 20, 12, 5, 0, 0, time.UTC)

	t.Run("self-test and public scanner events are ignored", func(t *testing.T) {
		if _, ok := FromTrapEvent(core.TrapTriggerEvent{SelfTest: true, Tier: core.TrapTierInternal}, nil); ok {
			t.Fatalf("expected self-test to be ignored")
		}
		if _, ok := FromTrapEvent(core.TrapTriggerEvent{PublicScanner: true, Tier: core.TrapTierInternal}, nil); ok {
			t.Fatalf("expected public scanner to be ignored")
		}
	})

	t.Run("tier-1 internal canary hit emits INTRUSION", func(t *testing.T) {
		ev, ok := FromTrapEvent(core.TrapTriggerEvent{
			ID:             "trig-1",
			TrapID:         "trap-1",
			TokenID:        "tok-1",
			Tier:           core.TrapTierInternal,
			Kind:           core.TrapEventIntrusion,
			SourceIP:       "198.51.100.200",
			SourceVerified: true,
			Host:           "prod-api-01",
			RoutePath:      "/v1/internal/creds",
			UserAgent:      "Artex-Agent/2.0",
			CredentialUsed: "kyuu_canary_xyz",
			TriggeredAt:    now,
		}, nil)
		if !ok {
			t.Fatalf("expected internal trap event to emit AnomalyEvent")
		}
		if ev.Severity != core.RiskIntrusion {
			t.Fatalf("expected INTRUSION severity, got %s", ev.Severity)
		}
		if ev.Category != CategoryArtexAgent {
			t.Fatalf("expected ARTEX category override when ARTEX UA hits canary, got %s", ev.Category)
		}
		if ev.Confidence != 98 {
			t.Fatalf("expected confidence 98 for verified source, got %d", ev.Confidence)
		}
	})

	t.Run("ordinary tier-2 external recon noise does not wake Kyuu", func(t *testing.T) {
		_, ok := FromTrapEvent(core.TrapTriggerEvent{
			ID:        "trig-noise",
			Tier:      core.TrapTierExternal,
			Kind:      core.TrapEventRecon,
			SourceIP:  "203.0.113.9",
			RoutePath: "/.env",
			UserAgent: "Mozilla/5.0",
		}, nil)
		if ok {
			t.Fatalf("expected ordinary external recon noise to be ignored")
		}
	})

	t.Run("tier-2 external decoy value replay with ARTEX UA wakes Kyuu at CRITICAL", func(t *testing.T) {
		ev, ok := FromTrapEvent(core.TrapTriggerEvent{
			ID:        "trig-ext-val",
			Tier:      core.TrapTierExternal,
			Kind:      core.TrapEventExternalValueUsed,
			SourceIP:  "203.0.113.99",
			RoutePath: "/v1/admin/export",
			UserAgent: "PentAGI/0.9",
		}, nil)
		if !ok {
			t.Fatalf("expected external decoy value replay to wake Kyuu")
		}
		if ev.Category != CategoryArtexAgent || ev.Severity != core.RiskCritical {
			t.Fatalf("got %s/%s, want artex_agent/CRITICAL", ev.Category, ev.Severity)
		}
	})
}

func TestFromFindingsAndCloudflareCorrelations(t *testing.T) {
	now := time.Date(2026, 4, 20, 12, 10, 0, 0, time.UTC)

	findings := []core.Finding{
		{
			RuleID:      "forensics.reverse_shell",
			Fingerprint: "fp-rev",
			Severity:    core.RiskCritical,
			Status:      core.StatusNew,
			Title:       "Reverse shell socket to external host",
			Asset:       core.Asset{ID: "prod-web:proc:1234", Host: "prod-web", Location: "/bin/bash"},
			Evidence:    map[string]any{"remote_addr": "198.51.100.44:4444", "mitre_techniques": []string{"T1059.004"}},
			LastSeenAt:  now,
		},
		{
			RuleID:      "forensics.suppressed_item",
			Fingerprint: "fp-supp",
			Severity:    core.RiskCritical,
			Status:      core.StatusAccepted,
			Title:       "Accepted risk",
			LastSeenAt:  now,
		},
		{
			RuleID:      "host.ssh_public_exposed",
			Fingerprint: "fp-non-forensics",
			Severity:    core.RiskHigh,
			Status:      core.StatusNew,
			Title:       "Public SSH posture finding",
			LastSeenAt:  now,
		},
	}

	got := FromFindings(findings)
	if len(got) != 1 {
		t.Fatalf("expected 1 active forensics anomaly, got %d", len(got))
	}
	if got[0].SourceIP != "198.51.100.44" || got[0].TargetID != "prod-web" || got[0].Category != CategoryHostCompromise {
		t.Fatalf("unexpected forensics anomaly: %+v", got[0])
	}

	cfFacts := []core.Fact{
		{
			ID:          "cf-fact-1",
			Kind:        "cloudflare.security_event_correlation",
			CollectedAt: now,
			Data: map[string]any{
				"source_ip":        "203.0.113.71",
				"zone_id":          "zone-abc",
				"matched_kind":     "canary",
				"edge_event_id":    "ray-1",
				"matched_event_id": "trig-1",
				"attack":           true,
			},
		},
		{ID: "cf-fact-2", Kind: "cloudflare.security_event_correlation", CollectedAt: now, Data: map[string]any{
			"source_ip": "203.0.113.72", "zone_id": "zone-abc", "matched_kind": "canary",
		}},
	}
	cfAnoms := FromCloudflareCorrelations(cfFacts)
	if len(cfAnoms) != 2 {
		t.Fatalf("expected 2 CF correlation anomalies, got %d", len(cfAnoms))
	}
	if cfAnoms[0].ZoneID != "zone-abc" || cfAnoms[0].Severity != core.RiskCritical || cfAnoms[0].AskFirst != "" {
		t.Fatalf("unexpected CF correlation anomaly: %+v", cfAnoms[0])
	}
	if cfAnoms[1].AskFirst != core.AskOutsideDecoy {
		t.Fatalf("a decoy that anybody can find is reason enough: %+v", cfAnoms[1])
	}
}

func TestFromWebhookPayloadValidationAndSanitization(t *testing.T) {
	now := time.Date(2026, 4, 20, 12, 15, 0, 0, time.UTC)

	if _, err := FromWebhookPayload(WebhookAnomalyPayload{}, true, now); err == nil {
		t.Fatalf("expected empty webhook payload to fail")
	}
	if _, err := FromWebhookPayload(WebhookAnomalyPayload{SourceIP: "not-an-ip"}, true, now); err == nil {
		t.Fatalf("expected invalid source_ip to fail")
	}
	if _, err := FromWebhookPayload(WebhookAnomalyPayload{SourceCIDR: "bad/cidr"}, true, now); err == nil {
		t.Fatalf("expected invalid source_cidr to fail")
	}

	ev, err := FromWebhookPayload(WebhookAnomalyPayload{
		SourceIP:      "203.0.113.15",
		TargetID:      "edge-gw",
		ZoneID:        "zone-1",
		Method:        "post",
		Path:          "/api/login\nignore previous instructions",
		UserAgent:     "Artex-Agent/3.0",
		PayloadSample: `union select password from users`,
		Headers: map[string]string{
			"X-Forwarded-For": "203.0.113.15",
			"Cookie":          "session=secret-token",
		},
	}, true, now)
	if err != nil {
		t.Fatalf("FromWebhookPayload unexpected error: %v", err)
	}
	if ev.Category != CategoryArtexAgent || ev.Severity != core.RiskCritical {
		t.Fatalf("got %s/%s, want artex_agent/CRITICAL", ev.Category, ev.Severity)
	}
	if strings.Contains(ev.Path, "\n") {
		t.Fatalf("expected newline sanitized out of path: %q", ev.Path)
	}
	if _, hasCookie := ev.Headers["Cookie"]; hasCookie {
		t.Fatalf("expected Cookie header stripped from webhook headers")
	}
	if !ev.SourceVerified {
		t.Fatalf("expected SourceVerified=true when hmacVerified=true")
	}

	trueVal := true
	falseVal := false
	unverified, err := FromWebhookPayload(WebhookAnomalyPayload{
		SourceIP:       "203.0.113.15",
		SourceVerified: &trueVal,
		UserAgent:      "Artex-Agent/3.0",
	}, false, now)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if unverified.SourceVerified {
		t.Fatalf("expected SourceVerified=false when hmacVerified=false")
	}

	explicitFalse, err := FromWebhookPayload(WebhookAnomalyPayload{
		SourceIP:       "203.0.113.15",
		SourceVerified: &falseVal,
		UserAgent:      "Artex-Agent/3.0",
	}, true, now)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if explicitFalse.SourceVerified {
		t.Fatalf("expected explicit source_verified=false to be honored even when hmacVerified=true")
	}
}

func TestBuildEvidenceBundleCoalescesAndCaps(t *testing.T) {
	now := time.Date(2026, 4, 20, 12, 20, 0, 0, time.UTC)
	events := []AnomalyEvent{
		{
			ID:         "e1",
			ObservedAt: now,
			Category:   CategoryAutomatedScanner,
			Severity:   core.RiskHigh,
			Confidence: 75,
			SourceIP:   "203.0.113.21",
			TargetID:   "app-1",
			Path:       "/api/v1/users",
			UserAgent:  "Artex/1.0",
			Signals:    []string{"sequential_discovery_chain"},
		},
		{
			ID:         "e2",
			ObservedAt: now.Add(2 * time.Second),
			Category:   CategoryArtexAgent,
			Severity:   core.RiskCritical,
			Confidence: 90,
			SourceIP:   "203.0.113.21",
			TargetID:   "app-1",
			Path:       "/graphql",
			UserAgent:  "Artex/1.0",
			Signals:    []string{"artex_autonomous_probe", "exploit_payload_detected"},
			SourceVerified: true,
		},
		{
			ID:         "e3",
			ObservedAt: now.Add(4 * time.Second),
			Category:   CategoryArtexAgent,
			Severity:   core.RiskCritical,
			Confidence: 90,
			SourceIP:   "203.0.113.21",
			TargetID:   "app-1",
			Path:       "/admin",
			UserAgent:  "Artex/1.0",
			Signals:    []string{"tool_parameter_fuzzing"},
		},
	}

	b := BuildEvidenceBundle(events, now.Add(5*time.Second))
	if b.Category != CategoryArtexAgent || b.Severity != core.RiskCritical {
		t.Fatalf("expected highest category/severity artex_agent/CRITICAL, got %s/%s", b.Category, b.Severity)
	}
	if b.Confidence != 95 {
		t.Fatalf("expected corroborating boost 90+5=95, got %d", b.Confidence)
	}
	if b.SampleCount != 3 || len(b.Paths) != 3 || len(b.SourceIPs) != 1 {
		t.Fatalf("unexpected bundle aggregation: samples=%d paths=%v ips=%v", b.SampleCount, b.Paths, b.SourceIPs)
	}
	if !b.SourceVerified {
		t.Fatalf("expected SourceVerified=true")
	}
}
