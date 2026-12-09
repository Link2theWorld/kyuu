package egress

import (
	"fmt"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Config validation accepts exactly the egress.oob_services the matcher builds from.
func TestOOBMatcherAgreesWithConfigValidation(t *testing.T) {
	entries := func(services, domainsEach int) []core.EgressOOBServiceEntry {
		out := make([]core.EgressOOBServiceEntry, services)
		for i := range out {
			out[i] = core.EgressOOBServiceEntry{Kind: OOBKindOAST}
			for j := 0; j < domainsEach; j++ {
				out[i].Domains = append(out[i].Domains, fmt.Sprintf("c%d-%d.capture.example.net", i, j))
			}
		}
		return out
	}
	one := func(kind string, domains ...string) []core.EgressOOBServiceEntry {
		return []core.EgressOOBServiceEntry{{Name: "corp-capture", Kind: kind, Domains: domains}}
	}
	for _, tc := range []struct {
		name  string
		cfg   core.EgressOOBServicesConfig
		valid bool
	}{
		{"empty", core.EgressOOBServicesConfig{}, true},
		{"extra and exempt", core.EgressOOBServicesConfig{
			Extra:  one(" OAST ", "capture.example.net", "*.relay.example.com", "Hook.Example.NET.", "webhook.site"),
			Exempt: []string{"oast.site", "*.trycloudflare.com"},
		}, true},
		{"unknown kind", core.EgressOOBServicesConfig{Extra: one("proxy", "capture.example.net")}, false},
		{"no domains", core.EgressOOBServicesConfig{Extra: one(OOBKindOAST)}, false},
		{"blank domain", core.EgressOOBServicesConfig{Extra: one(OOBKindOAST, " ")}, false},
		{"bare wildcard", core.EgressOOBServicesConfig{Extra: one(OOBKindOAST, "*")}, false},
		{"wildcard TLD", core.EgressOOBServicesConfig{Extra: one(OOBKindOAST, "*.net")}, false},
		{"inner wildcard", core.EgressOOBServicesConfig{Extra: one(OOBKindOAST, "a.*.example.net")}, false},
		{"single label", core.EgressOOBServicesConfig{Extra: one(OOBKindOAST, "capture")}, false},
		{"ip literal", core.EgressOOBServicesConfig{Extra: one(OOBKindOAST, "198.51.100.7")}, false},
		{"empty label", core.EgressOOBServicesConfig{Extra: one(OOBKindOAST, "a..example.net")}, false},
		{"leading hyphen", core.EgressOOBServicesConfig{Extra: one(OOBKindOAST, "-a.example.net")}, false},
		{"long label", core.EgressOOBServicesConfig{Extra: one(OOBKindOAST, fmt.Sprintf("%064d.example.net", 0))}, false},
		{"shell chars", core.EgressOOBServicesConfig{Extra: one(OOBKindOAST, "a;b.example.net")}, false},
		{"bad exempt", core.EgressOOBServicesConfig{Exempt: []string{"*.*.example.net"}}, false},
		{"exempt ip", core.EgressOOBServicesConfig{Exempt: []string{"203.0.113.9"}}, false},
		{"most services", core.EgressOOBServicesConfig{Extra: entries(maxOOBExtraServices, 1)}, true},
		{"too many services", core.EgressOOBServicesConfig{Extra: entries(maxOOBExtraServices+1, 1)}, false},
		{"most domains", core.EgressOOBServicesConfig{Extra: entries(maxOOBPatterns/8, 8)}, true},
		{"too many domains", core.EgressOOBServicesConfig{Extra: append(entries(maxOOBPatterns/8, 8), one(OOBKindOAST, "extra.capture.example.net")...)}, false},
	} {
		cfgErr := tc.cfg.Validate()
		extra := make([]OOBService, 0, len(tc.cfg.Extra))
		for _, e := range tc.cfg.Extra {
			extra = append(extra, OOBService{Name: e.Name, Kind: e.Kind, Domains: e.Domains})
		}
		_, matchErr := NewOOBMatcher(extra, tc.cfg.Exempt)
		if (cfgErr == nil) != tc.valid || (matchErr == nil) != tc.valid {
			t.Errorf("%s: config validation %v, matcher %v; want valid %v", tc.name, cfgErr, matchErr, tc.valid)
		}
	}
}
