package app

import (
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/egress"
)

func TestEgressRuleOptionsMapsOOBServices(t *testing.T) {
	raw := []byte(`
egress:
  oob_services:
    extra:
      - name: Internal capture
        kind: request_bin
        domains: ["*.capture.example.test"]
    exempt: [webhook.site]
`)
	var cfg core.Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("parse config: %v", err)
	}
	opts := egressRuleOptions(&cfg, nil)
	if len(opts.OOBServices) != 1 || opts.OOBServices[0].Kind != egress.OOBKindRequestBin || len(opts.OOBExempt) != 1 {
		t.Fatalf("unexpected OOB options: %+v / %v", opts.OOBServices, opts.OOBExempt)
	}
	if err := egress.RegisterRules(core.NewRegistry(), opts); err != nil {
		t.Fatalf("RegisterRules: %v", err)
	}
	m, err := egress.NewOOBMatcher(opts.OOBServices, opts.OOBExempt)
	if err != nil {
		t.Fatalf("NewOOBMatcher: %v", err)
	}
	if _, ok := m.Lookup("a.capture.example.test"); !ok {
		t.Error("extra service not matched")
	}
	if _, ok := m.Lookup("webhook.site"); ok {
		t.Error("exempt domain still matched")
	}

	cfg.Egress.OOBServices.Extra[0].Kind = "proxy"
	if err := egress.RegisterRules(core.NewRegistry(), egressRuleOptions(&cfg, nil)); err == nil {
		t.Fatal("expected an error for an unknown oob_services kind")
	}
}
