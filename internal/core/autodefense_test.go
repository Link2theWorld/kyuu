package core

import (
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestAutoDefenseConfigDefaultsAndOmitEmpty(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.AutoDefense.Configured() {
		t.Fatal("default config should not report AutoDefense.Configured()")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config validate: %v", err)
	}
	raw, err := yaml.Marshal(&cfg)
	if err != nil {
		t.Fatalf("marshal default config: %v", err)
	}
	if strings.Contains(string(raw), "auto_defense:") {
		t.Fatalf("zero-valued auto_defense must be omitted from YAML:\n%s", string(raw))
	}

	mode, err := cfg.AutoDefense.EffectiveMode()
	if err != nil || mode != AutoDefenseModeObserve {
		t.Fatalf("default mode = %q (%v), want %q", mode, err, AutoDefenseModeObserve)
	}
	sev, err := cfg.AutoDefense.EffectiveMinSeverity()
	if err != nil || sev != DefaultAutoDefenseMinSeverity {
		t.Fatalf("default min_severity = %q (%v), want %q", sev, err, DefaultAutoDefenseMinSeverity)
	}
	conf, err := cfg.AutoDefense.EffectiveMinConfidence()
	if err != nil || conf != DefaultAutoDefenseMinConfidence {
		t.Fatalf("default min_confidence = %d (%v), want %d", conf, err, DefaultAutoDefenseMinConfidence)
	}
	defTTL, maxTTL, err := cfg.AutoDefense.EffectiveTTLs()
	if err != nil || defTTL != DefaultAutoDefenseTTL || maxTTL != MaxAutoDefenseTTL {
		t.Fatalf("default TTLs = (%v, %v, %v)", defTTL, maxTTL, err)
	}
	cd, coal, poll, err := cfg.AutoDefense.EffectiveTimings()
	if err != nil || cd != DefaultAutoDefenseCooldown || coal != DefaultAutoDefenseCoalesceWindow || poll != DefaultAutoDefenseTarpitPoll {
		t.Fatalf("default timings = (%v, %v, %v, %v)", cd, coal, poll, err)
	}
	maxHr, maxConc, err := cfg.AutoDefense.EffectiveLimits()
	if err != nil || maxHr != DefaultAutoDefenseMaxWakesPerHr || maxConc != DefaultAutoDefenseMaxConcurrent {
		t.Fatalf("default limits = (%d, %d, %v)", maxHr, maxConc, err)
	}
}

func TestAutoDefenseConfigValidation(t *testing.T) {
	valid := AutoDefenseConfig{
		Enabled:                true,
		Mode:                   "auto",
		AllowWAFModify:         true,
		AllowFirewallHotDeploy: true,
		MinSeverity:            "HIGH",
		MinConfidence:          70,
		Cooldown:               "10m",
		CoalesceWindow:         "5s",
		MaxWakesPerHour:        20,
		MaxConcurrent:          4,
		DefaultTTL:             "12h",
		MaxTTL:                 "7d",
		WAFDefaultAction:       "managed_challenge",
		WAFBackend:             "nginx",
		TarpitPollInterval:     "3s",
		WebhookEnabled:         true,
		WebhookSecretVaultRef:  "anomaly_webhook_hmac",
		IgnoreCIDRs:            []string{"203.0.113.5", "198.51.100.0/24"},
		MissionTokenBudget:     12000,
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("expected valid config to pass: %v", err)
	}
	backend, err := valid.EffectiveWAFBackend()
	if err != nil || backend != "local_nginx" {
		t.Fatalf("nginx alias = %q (%v), want local_nginx", backend, err)
	}
	defTTL, maxTTL, err := valid.EffectiveTTLs()
	if err != nil || defTTL != 12*time.Hour || maxTTL != 168*time.Hour {
		t.Fatalf("parsed TTLs = (%v, %v, %v)", defTTL, maxTTL, err)
	}

	invalid := []struct {
		name string
		cfg  AutoDefenseConfig
	}{
		{"bad mode", AutoDefenseConfig{Mode: "yolo"}},
		{"bad severity", AutoDefenseConfig{MinSeverity: "PASS"}},
		{"confidence too high", AutoDefenseConfig{MinConfidence: 101}},
		{"confidence negative", AutoDefenseConfig{MinConfidence: -5}},
		{"ttl over ceiling", AutoDefenseConfig{MaxTTL: "200h"}},
		{"default exceeds max ttl", AutoDefenseConfig{DefaultTTL: "48h", MaxTTL: "24h"}},
		{"bad waf action", AutoDefenseConfig{WAFDefaultAction: "drop_all"}},
		{"bad waf backend", AutoDefenseConfig{WAFBackend: "iptables"}},
		{"bad ignore cidr", AutoDefenseConfig{IgnoreCIDRs: []string{"not-an-ip"}}},
		{"inline webhook secret", AutoDefenseConfig{WebhookSecretVaultRef: "ghp_1234567890abcdefghijklmnopqrstuv"}},
		{"negative token budget", AutoDefenseConfig{MissionTokenBudget: -1}},
		{"poll too fast", AutoDefenseConfig{TarpitPollInterval: "100ms"}},
		{"log poll too fast", AutoDefenseConfig{LogPollInterval: "100ms"}},
		{"access log traversal", AutoDefenseConfig{AccessLogPaths: []string{"../etc/shadow"}}},
		{"ssh log shell meta", AutoDefenseConfig{SSHLogPaths: []string{"/var/log/auth.log;id"}}},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cfg.Validate(); err == nil {
				t.Errorf("%s: expected validation error", tc.name)
			}
		})
	}

	validLogs := AutoDefenseConfig{
		AccessLogPaths:  []string{"/var/log/nginx/access.log"},
		SSHLogPaths:     []string{"/var/log/auth.log"},
		LogPollInterval: "5s",
	}
	if err := validLogs.Validate(); err != nil {
		t.Fatalf("expected valid log paths/interval to pass: %v", err)
	}
	if !validLogs.Configured() {
		t.Fatalf("expected Configured()=true when log paths set")
	}
}
