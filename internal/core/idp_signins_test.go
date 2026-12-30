package core

import (
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestIdPSignInLogsValidation(t *testing.T) {
	for name, tc := range map[string]struct{ yaml, want string }{
		"absent":        {"provider: okta", ""},
		"enabled":       {"provider: okta\nsign_in_logs: {enabled: true}", ""},
		"bounds":        {"provider: entra_id\nsign_in_logs: {enabled: true, lookback: 168h, max_events: 200000, service_principals_beta: true}", ""},
		"lookback long": {"provider: entra_id\nsign_in_logs: {lookback: 169h}", `core: cloud.idps[0].sign_in_logs.lookback "169h" must be`},
		"lookback text": {"provider: entra_id\nsign_in_logs: {lookback: day}", "sign_in_logs.lookback"},
		"max_events":    {"provider: entra_id\nsign_in_logs: {max_events: 200001}", "sign_in_logs.max_events 200001 must be from 1000 to 200000"},
		"negative":      {"provider: entra_id\nsign_in_logs: {thresholds: {success_min_failures: -1}}", "sign_in_logs.thresholds.success_min_failures -1 must be"},
		"gap":           {"provider: entra_id\nsign_in_logs: {thresholds: {spray_max_median_gap: 5m}}", "sign_in_logs.thresholds.spray_max_median_gap"},
		"provider":      {"provider: google_workspace\nsign_in_logs: {enabled: true}", "sign_in_logs.enabled is available for entra_id and okta only"},
		"beta provider": {"provider: okta\nsign_in_logs: {service_principals_beta: true}", "sign_in_logs.service_principals_beta is available for entra_id only"},
		"apps":          {"provider: entra_id\napp_inventory: {enabled: true}", ""},
		"apps provider": {"provider: okta\napp_inventory: {enabled: true}", "app_inventory.enabled is available for entra_id only"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := DefaultConfig()
			var idp IdPConfig
			if err := yaml.Unmarshal([]byte(tc.yaml), &idp); err != nil {
				t.Fatal(err)
			}
			cfg.Cloud.IdPs = []IdPConfig{idp}
			err := cfg.Validate()
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("Validate() = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestIdPSignInLogsDefaults(t *testing.T) {
	got, err := IdPSignInLogsConfig{}.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	want := IdPSignInSettings{Lookback: 24 * time.Hour, MaxEvents: 50_000, SprayMinUsers: 20, SprayMaxMedianGap: 2 * time.Second, SprayMinAttemptsPerHour: 200,
		DistributedMinUsers: 30, DistributedMinSources: 10, SuccessMinFailures: 100, SuccessMinUsers: 20, ServicePrincipalsPerSource: 3}
	if got != want {
		t.Fatalf("defaults %+v", got)
	}
	out, err := yaml.Marshal(IdPConfig{Provider: "okta"})
	if err != nil || strings.Contains(string(out), "sign_in_logs") || strings.Contains(string(out), "app_inventory") {
		t.Fatalf("saved configuration names an unused option: %s %v", out, err)
	}
}
