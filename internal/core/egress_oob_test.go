package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigValidatesOOBServices(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Egress.OOBServices = EgressOOBServicesConfig{
		Extra:  []EgressOOBServiceEntry{{Name: "corp-capture", Kind: " OAST ", Domains: []string{"capture.example.net", "*.relay.example.com", "Hook.Example.NET."}}},
		Exempt: []string{"oast.site", "*.trycloudflare.com"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid egress.oob_services: %v", err)
	}

	extra := func(kind string, domains ...string) EgressOOBServicesConfig {
		return EgressOOBServicesConfig{Extra: []EgressOOBServiceEntry{{Name: "corp-capture", Kind: kind, Domains: domains}}}
	}
	for _, tc := range []struct {
		name string
		oob  EgressOOBServicesConfig
		want string
	}{
		{"unknown kind", extra("proxy", "capture.example.net"), `egress.oob_services.extra[0]: kind "proxy"`},
		{"no domains", extra("oast"), "egress.oob_services.extra[0]: no domains"},
		{"single label", extra("oast", "capture"), `egress.oob_services.extra[0]: invalid domain "capture"`},
		{"wildcard TLD", extra("oast", "*.net"), `invalid domain "*.net"`},
		{"inner wildcard", extra("oast", "a.*.example.net"), `invalid domain "a.*.example.net"`},
		{"ip literal", extra("oast", "198.51.100.7"), "IP addresses are not supported"},
		{"shell chars", extra("oast", "a;b.example.net"), `invalid domain "a;b.example.net"`},
		{"bad exempt", EgressOOBServicesConfig{Exempt: []string{"*.*.example.net"}}, `egress.oob_services.exempt[0]: invalid domain`},
	} {
		cfg := DefaultConfig()
		cfg.Egress.OOBServices = tc.oob
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}

	path := filepath.Join(t.TempDir(), "kyuu.yaml")
	if err := SaveConfig(path, &cfg); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	bad := strings.Replace(string(raw), "OAST", "proxy", 1)
	if bad == string(raw) {
		t.Fatalf("saved config has no oob_services kind:\n%s", raw)
	}
	if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), "egress.oob_services.extra[0]") {
		t.Fatalf("LoadConfig accepted an invalid oob_services kind: %v", err)
	}
}
