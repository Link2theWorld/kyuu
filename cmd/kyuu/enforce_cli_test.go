package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

func TestCLI_EnforceCommands(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "kyuu.yaml")
	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = filepath.Join(dir, "kyuu.db")
	cfg.Storage.VaultPath = filepath.Join(dir, "vault.enc")
	cfg.Storage.LedgerPath = filepath.Join(dir, "audit_ledger.jsonl")
	cfg.Enforcement = core.EnforcementConfig{Mode: "auto", Rules: core.EnforcementRules{Deny: []string{"block_source(10.0.0.0/8)"}}}
	if err := core.SaveConfig(cfgPath, &cfg); err != nil {
		t.Fatal(err)
	}

	// A pending action as the classifier queues it.
	now := time.Now().UTC()
	exp := now.Add(24 * time.Hour)
	cand := containment.Candidate{
		Key: "restrict_service_port|gpu-01|3000", Kind: containment.ActionRestrictServicePort, TargetID: "gpu-01",
		Severity: core.RiskCritical, Source: containment.SourceRuleZT02Panel, Summary: "Open WebUI 3000 open to the internet",
		Port: &containment.ServicePortSpec{TargetID: "gpu-01", Service: "open-webui", Port: 3000, Proto: "tcp"},
	}
	raw, err := json.Marshal(cand)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutEnforcementRecord(ctx, core.EnforcementRecord{
		ID: "enf_0123456789ab", Key: cand.Key, Kind: string(cand.Kind), TargetID: "gpu-01", Subject: "open-webui:3000",
		Summary: cand.Summary, Status: core.EnforcementPending, Verdict: "ask", Reason: "auth_unknown", Severity: core.RiskCritical,
		Source: cand.Source, Candidate: string(raw), CreatedAt: now, UpdatedAt: now, ExpiresAt: &exp,
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	run := func(args ...string) (string, string, int) {
		t.Helper()
		var out, errBuf bytes.Buffer
		code := Execute(ctx, append([]string{"--config", cfgPath, "--no-color"}, args...), strings.NewReader(""), &out, &errBuf)
		assertCleanCopy(t, strings.Join(args, " "), out.String())
		return out.String(), errBuf.String(), code
	}

	out, _, code := run("help", "enforce")
	if code != 0 || !strings.Contains(out, "kyuu enforce approve <id>") || !strings.Contains(out, "--pending") || !strings.Contains(out, "kyuu enforce off") {
		t.Fatalf("help enforce: %d\n%s", code, out)
	}
	if out, _, _ := run("help"); !strings.Contains(out, "enforce") {
		t.Fatalf("root help misses enforce:\n%s", out)
	}

	out, errOut, code := run("enforce", "list", "--pending", "--json")
	var recs []core.EnforcementRecord
	if code != 0 || json.Unmarshal([]byte(out), &recs) != nil || len(recs) != 1 || recs[0].ID != "enf_0123456789ab" {
		t.Fatalf("list --pending --json: %d %s %s", code, out, errOut)
	}
	out, _, code = run("enforce", "list")
	if code != 0 || !strings.Contains(out, "enf_0123456789ab") || !strings.Contains(out, "pending") || !strings.Contains(out, "open-webui:3000") {
		t.Fatalf("list: %d\n%s", code, out)
	}

	out, _, code = run("enforce", "status", "--json")
	var status struct {
		EffectiveMode string `json:"effective_mode"`
		Stopped       bool   `json:"stopped"`
		Pending       int    `json:"pending"`
		Rules         struct {
			Deny []string `json:"deny"`
		} `json:"rules"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &status) != nil || status.EffectiveMode != "auto" || status.Stopped || status.Pending != 1 || len(status.Rules.Deny) != 1 {
		t.Fatalf("status --json: %d %s", code, out)
	}

	for name, args := range map[string][]string{
		"both filters":   {"enforce", "list", "--pending", "--active"},
		"missing id":     {"enforce", "approve"},
		"extra argument": {"enforce", "status", "extra"},
		"unknown":        {"enforce", "flush"},
		"owners: verb":   {"enforce", "owners", "forget", "203.0.113.7"},
		"owners: no one": {"enforce", "owners", "add"},
	} {
		if _, _, code := run(args...); code != 2 {
			t.Errorf("%s: exit %d, want 2", name, code)
		}
	}
	if _, errOut, code := run("enforce", "rollback", "enf_0123456789ab"); code != 1 || errOut == "" {
		t.Fatalf("rollback of a pending action: %d %q", code, errOut)
	}
	if _, _, code := run("enforce", "approve", "enf_ffffffffffff"); code != 1 {
		t.Fatalf("approve unknown id: %d", code)
	}

	out, _, code = run("enforce", "deny", "enf_01234567")
	if code != 0 || !strings.Contains(out, "enf_0123456789ab") || !strings.Contains(out, "rejected") {
		t.Fatalf("deny by prefix: %d\n%s", code, out)
	}
	if out, _, code := run("enforce", "list", "--pending"); code != 0 || out != " No enforcement actions\n" {
		t.Fatalf("list after deny: %d %q", code, out)
	}

	out, _, code = run("enforce", "off", "--json")
	var off containment.OffReport
	if code != 0 || json.Unmarshal([]byte(out), &off) != nil || len(off.Errors) != 0 {
		t.Fatalf("off --json: %d %s", code, out)
	}
	out, _, code = run("enforce", "status")
	if code != 0 || !strings.Contains(out, "stopped · mode observe · configured auto · resume with kyuu enforce on") {
		t.Fatalf("status after off: %d\n%s", code, out)
	}
	out, _, code = run("enforce", "on")
	if code != 0 || !strings.Contains(out, "mode auto") {
		t.Fatalf("on: %d\n%s", code, out)
	}

	if out, _, code := run("enforce", "owners"); code != 0 || out != " KYUU knows no address of the owner or of visitors\n" {
		t.Fatalf("owners: %d %q", code, out)
	}
	for _, args := range [][]string{{"add", "203.0.113.7"}, {"add", "2001:db8:1:2::7"}, {"remove", "203.0.113.7"}} {
		if _, errOut, code := run(append([]string{"enforce", "owners"}, args...)...); code != 0 {
			t.Fatalf("%v: %d %s", args, code, errOut)
		}
	}
	if out, _, _ := run("enforce", "owners"); out != " 2001:db8:1:2::/64 · added by hand\n Removed · 203.0.113.7\n" {
		t.Fatalf("owners: %q", out)
	}
	var owners []core.Owner
	if out, _, code := run("enforce", "owners", "--json"); code != 0 || json.Unmarshal([]byte(out), &owners) != nil || len(owners) != 2 {
		t.Fatalf("owners --json: %d %s", code, out)
	}
	for _, args := range [][]string{{"remove", "203.0.113.9"}, {"add", "home"}} {
		if _, errOut, code := run(append([]string{"enforce", "owners"}, args...)...); code != 1 || errOut == "" {
			t.Fatalf("%v: %d %q", args, code, errOut)
		}
	}
}
