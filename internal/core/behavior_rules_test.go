package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBehaviorRulesValidation(t *testing.T) {
	tests := map[string]struct {
		cfg  CloudflareBehaviorRules
		want string // substring of the error, "" for valid
	}{
		"off":                      {CloudflareBehaviorRules{}, ""},
		"off with match_on":        {CloudflareBehaviorRules{MatchOn: []string{"ja4"}}, ""},
		"missing match_on":         {CloudflareBehaviorRules{Enabled: true}, "cloudflare.waf.behavior_rules.match_on is required"},
		"unknown match_on":         {CloudflareBehaviorRules{Enabled: true, MatchOn: []string{"ip"}}, "cloudflare.waf.behavior_rules.match_on[0]"},
		"empty match_on entry":     {CloudflareBehaviorRules{Enabled: true, MatchOn: []string{""}}, "cloudflare.waf.behavior_rules.match_on[0]"},
		"all values":               {CloudflareBehaviorRules{Enabled: true, MatchOn: []string{"path_and_client", "ja4", "asn"}, Action: "js_challenge", TTL: "6h", MaxActive: 5}, ""},
		"block with path":          {CloudflareBehaviorRules{Enabled: true, MatchOn: []string{"asn", "path_and_client"}, Action: "block"}, ""},
		"block without path":       {CloudflareBehaviorRules{Enabled: true, MatchOn: []string{"ja4", "asn"}, Action: "block"}, "cloudflare.waf.behavior_rules.action block requires path_and_client"},
		"unknown action":           {CloudflareBehaviorRules{Enabled: true, MatchOn: []string{"ja4"}, Action: "log"}, "cloudflare.waf.behavior_rules.action"},
		"unknown action while off": {CloudflareBehaviorRules{Action: "skip"}, "cloudflare.waf.behavior_rules.action"},
		"ttl above max_ttl":        {CloudflareBehaviorRules{Enabled: true, MatchOn: []string{"ja4"}, TTL: "49h"}, "cloudflare.waf.behavior_rules.ttl"},
		"ttl not positive":         {CloudflareBehaviorRules{Enabled: true, MatchOn: []string{"ja4"}, TTL: "0s"}, "cloudflare.waf.behavior_rules.ttl"},
		"max_active too large":     {CloudflareBehaviorRules{Enabled: true, MatchOn: []string{"ja4"}, MaxActive: 21}, "cloudflare.waf.behavior_rules.max_active"},
		"max_active negative":      {CloudflareBehaviorRules{Enabled: true, MatchOn: []string{"ja4"}, MaxActive: -1}, "cloudflare.waf.behavior_rules.max_active"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.AutoDefense.MaxTTL = "48h"
			cfg.Cloudflare.WAF.BehaviorRules = tc.cfg
			err := cfg.Validate()
			if tc.want == "" {
				if err != nil {
					t.Fatalf("Validate: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestBehaviorRulesDefaults(t *testing.T) {
	var b CloudflareBehaviorRules
	if a, err := b.EffectiveAction(); err != nil || a != "managed_challenge" {
		t.Fatalf("action %q, %v", a, err)
	}
	if n, err := b.EffectiveMaxActive(); err != nil || n != DefaultBehaviorRulesMaxActive {
		t.Fatalf("max_active %d, %v", n, err)
	}
	if ttl, err := b.EffectiveTTL(AutoDefenseConfig{DefaultTTL: "3h"}); err != nil || ttl != 3*time.Hour {
		t.Fatalf("ttl %s, %v", ttl, err)
	}
	b.MatchOn = []string{" ASN ", "asn", "ja4"}
	if m, err := b.EffectiveMatchOn(); err != nil || strings.Join(m, ",") != "asn,ja4" {
		t.Fatalf("match_on %v, %v", m, err)
	}
}

func TestLoadConfigBehaviorRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kyuu.yaml")
	if err := os.WriteFile(path, []byte("cloudflare:\n  waf:\n    behavior_rules:\n      enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), "cloudflare.waf.behavior_rules.match_on") {
		t.Fatalf("got %v", err)
	}

	// A config that does not use the section does not write it.
	cfg := DefaultConfig()
	if err := SaveConfig(path, &cfg); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "behavior_rules") {
		t.Fatal("unused behavior_rules section was written")
	}
}
