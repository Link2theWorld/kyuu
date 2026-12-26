package app

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/ad"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

const (
	adTestPassphrase = "ad-wiring-test-pass"
	adTestBindValue  = "synthetic-bind-value-7f3a"
)

// fakeADSession serves a tiny synthetic domain: the domain object only.
type fakeADSession struct {
	searches int
	closed   bool
}

func (s *fakeADSession) Search(_ context.Context, req ad.SearchRequest) (ad.SearchPage, error) {
	s.searches++
	if req.Scope == ad.ScopeBase && strings.EqualFold(req.BaseDN, "DC=example,DC=com") && len(req.Attributes) > 1 {
		return ad.SearchPage{Entries: []ad.Entry{{DN: "DC=example,DC=com", Attrs: map[string][][]byte{
			"objectsid":                 {[]byte("S-1-5-21-1000000001-2000000002-3000000003")},
			"minpwdlength":              {[]byte("7")},
			"lockoutthreshold":          {[]byte("0")},
			"pwdproperties":             {[]byte("1")},
			"ms-ds-machineaccountquota": {[]byte("10")},
		}}}}, nil
	}
	return ad.SearchPage{}, nil
}

func (s *fakeADSession) Close() error {
	s.closed = true
	return nil
}

func adDomain(id string) core.ADDomainConfig {
	return core.ADDomainConfig{
		ID:               id,
		LDAPURL:          "ldaps://dc01.example.com",
		BaseDN:           "DC=example,DC=com",
		BindDN:           "svc_kyuu@example.com",
		PasswordVaultRef: "ad_" + id + "_bind",
	}
}

// setupADConfig writes a config with the given domains and stores a bind value for each in the Vault.
func setupADConfig(t *testing.T, domains ...core.ADDomainConfig) (GlobalOptions, *bytes.Buffer) {
	t.Helper()
	cfgPath := filepath.Join(t.TempDir(), "kyuu.yaml")
	cfg := core.DefaultConfig()
	anchorStoragePaths(&cfg, cfgPath)
	cfg.AD.Domains = domains
	var out bytes.Buffer
	g := GlobalOptions{
		ConfigPath: cfgPath,
		Passphrase: adTestPassphrase,
		NoLLM:      true,
		NoColor:    true,
		Stdout:     &out,
		Stderr:     io.Discard,
		Now:        func() time.Time { return time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC) },
	}
	vault, err := OpenVaultIfNeeded(g, &cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range domains {
		if err := vault.Set(d.PasswordVaultRef, adTestBindValue); err != nil {
			t.Fatal(err)
		}
	}
	if err := core.SaveConfig(cfgPath, &cfg); err != nil {
		t.Fatal(err)
	}
	return g, &out
}

func stubADDial(t *testing.T, fn func(d core.ADDomainConfig, password string) (ad.Session, ad.ConnInfo, error)) {
	t.Helper()
	prev := adDial
	adDial = func(_ context.Context, d core.ADDomainConfig, password string) (ad.Session, ad.ConnInfo, error) {
		return fn(d, password)
	}
	t.Cleanup(func() { adDial = prev })
}

func TestHasV2VaultRefsIncludesAD(t *testing.T) {
	cfg := core.DefaultConfig()
	if hasV2VaultRefs(&cfg) {
		t.Fatal("default config has no vault refs")
	}
	cfg.AD.Domains = []core.ADDomainConfig{adDomain("corp")}
	if !hasV2VaultRefs(&cfg) {
		t.Fatal("AD bind password ref should open the Vault")
	}
}

func TestRunAuditIncludesAD(t *testing.T) {
	g, _ := setupADConfig(t, adDomain("corp"))
	sess := &fakeADSession{}
	stubADDial(t, func(d core.ADDomainConfig, password string) (ad.Session, ad.ConnInfo, error) {
		if d.ID != "corp" || password != adTestBindValue {
			t.Errorf("dial got domain %q and an unexpected bind value", d.ID)
		}
		return sess, ad.ConnInfo{TLSMode: "ldaps"}, nil
	})
	rep, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true, Quiet: true})
	if err != nil {
		t.Fatal(err)
	}
	if !sess.closed || sess.searches == 0 {
		t.Errorf("session searched %d times, closed %v", sess.searches, sess.closed)
	}
	got := map[string]bool{}
	for _, f := range rep.Findings {
		if strings.HasPrefix(f.RuleID, "ad.") {
			got[f.RuleID] = true
			if f.Asset.Host != "ad:corp" {
				t.Errorf("%s asset host = %q", f.RuleID, f.Asset.Host)
			}
		}
	}
	for _, rule := range []string{ad.RuleWeakPasswordPolicy, ad.RuleMachineAccountQuota} {
		if !got[rule] {
			t.Errorf("audit report misses %s (got %v)", rule, got)
		}
	}
}

func TestRunAuditReportsUnreachableDomain(t *testing.T) {
	g, _ := setupADConfig(t, adDomain("corp"))
	stubADDial(t, func(core.ADDomainConfig, string) (ad.Session, ad.ConnInfo, error) {
		return nil, ad.ConnInfo{}, &ad.StageError{Stage: ad.StageConnect, Err: errors.New("i/o timeout")}
	})
	rep, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true, Quiet: true})
	var partial *PartialAuditError
	if !errors.As(err, &partial) || rep == nil || !strings.Contains(err.Error(), "ad domain corp") || !strings.Contains(err.Error(), "connect") {
		t.Fatalf("want a partial audit with a connect error for domain corp, got %v", err)
	}
}

func TestRunAuditAbortsWithoutADBindValue(t *testing.T) {
	g, _ := setupADConfig(t, adDomain("corp"))
	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		t.Fatal(err)
	}
	cfg.AD.Domains = append(cfg.AD.Domains, adDomain("lab"))
	if err := core.SaveConfig(g.ConfigPath, cfg); err != nil {
		t.Fatal(err)
	}
	stubADDial(t, func(core.ADDomainConfig, string) (ad.Session, ad.ConnInfo, error) {
		return &fakeADSession{}, ad.ConnInfo{TLSMode: "ldaps"}, nil
	})
	rep, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true, Quiet: true})
	var partial *PartialAuditError
	if err == nil || errors.As(err, &partial) || rep != nil || !strings.Contains(err.Error(), "ad domain lab") {
		t.Fatalf("want an aborted audit for the missing lab bind value, got %v", err)
	}
}

func TestCollectADFactsWithoutDomains(t *testing.T) {
	cfg := core.DefaultConfig()
	stubADDial(t, func(core.ADDomainConfig, string) (ad.Session, ad.ConnInfo, error) {
		t.Fatal("dial must not run without ad.domains")
		return nil, ad.ConnInfo{}, nil
	})
	facts, err := collectADFacts(context.Background(), &cfg, nil, nil)
	if err != nil || facts != nil {
		t.Fatalf("facts=%v err=%v", facts, err)
	}
	cfg.AD.Domains = []core.ADDomainConfig{adDomain("corp")}
	if _, err := collectADFacts(context.Background(), &cfg, nil, nil); err == nil || !strings.Contains(err.Error(), "vault is not open") {
		t.Fatalf("want vault error, got %v", err)
	}
}

func TestRunADCheck(t *testing.T) {
	lab := adDomain("lab")
	lab.LDAPURL, lab.StartTLS = "ldap://192.0.2.10:389", true
	g, out := setupADConfig(t, adDomain("corp"), lab)
	sessions := map[string]*fakeADSession{}
	stubADDial(t, func(d core.ADDomainConfig, password string) (ad.Session, ad.ConnInfo, error) {
		if password != adTestBindValue {
			t.Errorf("unexpected bind value for %s", d.ID)
		}
		if d.ID == "lab" {
			return nil, ad.ConnInfo{}, &ad.StageError{Stage: ad.StageBind, Code: 49, Err: errors.New("LDAP Result Code 49 \"Invalid Credentials\"")}
		}
		s := &fakeADSession{}
		sessions[d.ID] = s
		return s, ad.ConnInfo{TLSMode: "ldaps", TLSVersion: "TLS 1.3", Verified: true}, nil
	})

	results, err := RunADCheck(context.Background(), g, ADCheckOptions{})
	if partial := requireTask(t, err, "ad check"); len(partial.Failed) != 1 || !strings.Contains(err.Error(), "ad domain lab: bind: LDAP Result Code 49") {
		t.Fatalf("want one failed domain with its stage and reason, got %v", err)
	}
	if len(results) != 2 || !results[0].Bound || results[1].Bound || results[1].Stage != ad.StageBind {
		t.Fatalf("results = %+v", results)
	}
	if s := sessions["corp"]; s == nil || !s.closed || s.searches != 0 {
		t.Fatalf("check must bind and close without searching: %+v", s)
	}
	text := out.String()
	for _, want := range []string{"AD check", "dc01.example.com:636", "ldaps TLS 1.3 · certificate verified · bind ok", "192.0.2.10:389", "failed at bind"} {
		if !strings.Contains(text, want) {
			t.Errorf("output misses %q:\n%s", want, text)
		}
	}
	for _, secret := range []string{adTestBindValue, adTestPassphrase, "svc_kyuu", "DC=example"} {
		if strings.Contains(text, secret) {
			t.Errorf("output contains %q:\n%s", secret, text)
		}
	}
	if err := ui.ValidateCopy(text); err != nil {
		t.Errorf("copy rules: %v", err)
	}

	out.Reset()
	results, err = RunADCheck(context.Background(), g, ADCheckOptions{DomainID: "corp"})
	if err != nil || len(results) != 1 || results[0].DomainID != "corp" {
		t.Fatalf("--domain corp: %+v %v", results, err)
	}
	if _, err := RunADCheck(context.Background(), g, ADCheckOptions{DomainID: "missing"}); err == nil {
		t.Error("unknown domain should fail")
	}
}

func TestRunADCheckReportsMissingVaultKey(t *testing.T) {
	g, out := setupADConfig(t, adDomain("corp"))
	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		t.Fatal(err)
	}
	cfg.AD.Domains[0].PasswordVaultRef = "ad_other_bind"
	if err := core.SaveConfig(g.ConfigPath, cfg); err != nil {
		t.Fatal(err)
	}
	stubADDial(t, func(core.ADDomainConfig, string) (ad.Session, ad.ConnInfo, error) {
		t.Fatal("dial must not run without a bind value")
		return nil, ad.ConnInfo{}, nil
	})
	results, err := RunADCheck(context.Background(), g, ADCheckOptions{})
	if err == nil || len(results) != 1 || results[0].Stage != ad.StageConfig {
		t.Fatalf("results=%+v err=%v", results, err)
	}
	if !strings.Contains(out.String(), "failed at config") {
		t.Errorf("output:\n%s", out.String())
	}
}

func TestRunADCheckWithoutDomains(t *testing.T) {
	g, _ := setupADConfig(t)
	if _, err := RunADCheck(context.Background(), g, ADCheckOptions{}); err == nil || !strings.Contains(err.Error(), "no ad.domains") {
		t.Fatalf("err = %v", err)
	}
}

func TestADEndpoint(t *testing.T) {
	cases := map[string]string{
		"ldaps://dc01.example.com": "dc01.example.com:636",
		"ldap://dc01.example.com":  "dc01.example.com:389",
		"LDAPS://192.0.2.10:3269":  "192.0.2.10:3269",
		"ldaps://[2001:db8::10]":   "[2001:db8::10]:636",
		"ldaps://":                 "?",
		"::not a url":              "?",
	}
	for raw, want := range cases {
		if got := adEndpoint(core.ADDomainConfig{LDAPURL: raw}); got != want {
			t.Errorf("adEndpoint(%q) = %q, want %q", raw, got, want)
		}
	}
}
