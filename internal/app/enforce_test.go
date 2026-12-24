package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/egress"
	"github.com/Link2theWorld/kyuu/internal/forensics"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/target"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
)

// enforceTestIptables records every invocation (tab-separated argv) and answers like a host with INPUT,
// OUTPUT and DOCKER-USER chains and empty KYUU chains.
const enforceTestIptables = `#!/bin/sh
name=${0##*/}
{
    printf '%s' "$name"
    for a in "$@"; do printf '\t%s' "$a"; done
    printf '\n'
} >>"$FAKE_LOG"
verb='' chain='' next=''
for a in "$@"; do
    if [ -n "$verb" ] && [ -n "$chain" ] && [ -z "$next" ]; then next=$a; fi
    if [ -n "$verb" ] && [ -z "$chain" ]; then chain=$a; fi
    if [ -z "$verb" ]; then
        case "$a" in -L | -C | -D | -N | -F | -X | -I | -A) verb=$a ;; esac
    fi
done
case "$verb" in
    -C) exit 1 ;;
    -D)
        case "$next" in -j) exit 1 ;; esac
        ;;
esac
exit 0
`

const enforceTestSSHClient = "192.0.2.250"

type enforceScriptRun struct {
	Request string
	Calls   [][]string
}

// enforceScriptHost is a target.SSHRunner that runs scripts/kyuu-enforce.sh locally with fake iptables,
// as the forced command of the write identity would on a target.
type enforceScriptHost struct {
	shell, script, dir, bin string

	mu   sync.Mutex
	runs []enforceScriptRun
}

func newEnforceScriptHost(t *testing.T) *enforceScriptHost {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("kyuu-enforce.sh tests must not run as root")
	}
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh in PATH")
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "kyuu-enforce.sh"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"iptables", "ip6tables"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(enforceTestIptables), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return &enforceScriptHost{shell: shell, script: script, dir: dir, bin: bin}
}

func (h *enforceScriptHost) Run(ctx context.Context, req target.SSHExecRequest) (target.SSHExecResult, error) {
	if req.Command != target.EnforceRemoteCommand || req.User != core.DefaultEnforceSSHUser || req.Host != "192.0.2.10" {
		return target.SSHExecResult{}, fmt.Errorf("unexpected ssh request %s@%s %q", req.User, req.Host, req.Command)
	}
	body, err := io.ReadAll(req.Stdin)
	if err != nil {
		return target.SSHExecResult{}, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	logPath := filepath.Join(h.dir, fmt.Sprintf("calls-%d.log", len(h.runs)))
	cmd := exec.CommandContext(ctx, h.shell, h.script)
	cmd.Env = []string{
		"PATH=/usr/bin:/bin:/usr/sbin:/sbin",
		"FAKE_LOG=" + logPath,
		"KYUU_ENFORCE_TEST_BIN=" + h.bin,
		"SSH_CLIENT=" + enforceTestSSHClient + " 50022 22",
	}
	cmd.Dir = h.dir
	cmd.Stdin = bytes.NewReader(body)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()
	exit := 0
	var ee *exec.ExitError
	if errors.As(runErr, &ee) {
		exit = ee.ExitCode()
	} else if runErr != nil {
		return target.SSHExecResult{}, runErr
	}
	run := enforceScriptRun{Request: string(body)}
	raw, _ := os.ReadFile(logPath)
	for _, line := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
		if line != "" {
			run.Calls = append(run.Calls, strings.Split(line, "\t"))
		}
	}
	h.runs = append(h.runs, run)
	return target.SSHExecResult{Stdout: stdout.String(), Stderr: stderr.String(), ExitCode: exit}, nil
}

func (h *enforceScriptHost) snapshot() []enforceScriptRun {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]enforceScriptRun(nil), h.runs...)
}

// recordingHostChannel answers like kyuu-enforce without running anything.
type recordingHostChannel struct {
	mu        sync.Mutex
	available map[string]bool
	reqs      []string
}

func (h *recordingHostChannel) Name() string { return "recording_host" }

func (h *recordingHostChannel) Available(id string) bool { return h.available[id] }

func (h *recordingHostChannel) Enforce(_ context.Context, targetID string, req containment.EnforceRequest) (containment.EnforceReceipt, error) {
	if _, err := req.Render(); err != nil {
		return containment.EnforceReceipt{}, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	line := fmt.Sprintf("%s %s %s", targetID, req.Op, req.ID)
	if req.Kind != "" {
		line += " " + string(req.Kind)
	}
	if req.Src != "" {
		line += " " + req.Src
	}
	if req.Port != 0 {
		line += fmt.Sprintf(" %d", req.Port)
	}
	h.reqs = append(h.reqs, line)
	return containment.EnforceReceipt{Op: string(req.Op), Status: "ok", ID: req.ID, Rules: 1, Families: "4"}, nil
}

func (h *recordingHostChannel) requests() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.reqs...)
}

type recordingAIApps struct {
	calls []string
}

func (a *recordingAIApps) Name() string { return "recording_ai" }

func (a *recordingAIApps) DisableChatUIItem(_ context.Context, s containment.ChatUIItemSpec) (containment.DriverReceipt, error) {
	a.calls = append(a.calls, "disable "+s.App+" "+s.ItemType+":"+s.ItemID)
	return containment.DriverReceipt{Driver: a.Name(), Target: s.App}, nil
}

func (a *recordingAIApps) RestoreChatUIItem(_ context.Context, s containment.ChatUIItemSpec, _ containment.DriverReceipt) error {
	a.calls = append(a.calls, "restore "+s.App+" "+s.ItemType+":"+s.ItemID)
	return nil
}

func (a *recordingAIApps) BlockGatewayKey(_ context.Context, s containment.GatewayKeySpec) (containment.DriverReceipt, error) {
	a.calls = append(a.calls, "block "+s.App+" "+s.TokenHash)
	return containment.DriverReceipt{Driver: a.Name(), Target: s.App}, nil
}

func (a *recordingAIApps) UnblockGatewayKey(_ context.Context, s containment.GatewayKeySpec, _ containment.DriverReceipt) error {
	a.calls = append(a.calls, "unblock "+s.App+" "+s.TokenHash)
	return nil
}

// enforceFixtureFindings returns the ZT-02 findings of the AI host fixture and the out-of-band egress findings
// of the egress fixture, both on target gpu-01.
func enforceFixtureFindings(t *testing.T) []core.Finding {
	t.Helper()
	ctx := context.Background()
	cfg := core.DefaultConfig()
	fx := core.TargetConfig{ID: "gpu-01", Type: core.TargetTypeFixture, FixturePath: filepath.Join("..", "zerotrust", "testdata", "ai-host")}
	cfg.Targets = []core.TargetConfig{fx}
	facts, err := collectors.NewFixtureCollector(&cfg).Collect(ctx, fx)
	if err != nil {
		t.Fatal(err)
	}
	var out []core.Finding
	reg := core.NewRegistry()
	if err := zerotrust.RegisterAll(reg); err != nil {
		t.Fatal(err)
	}
	eval := core.NewEvalContext(facts, &cfg, time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC))
	for _, r := range reg.Rules() {
		fs, err := r.Evaluate(ctx, eval)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fs {
			if strings.HasPrefix(f.RuleID, "zt02.") {
				out = append(out, f)
			}
		}
	}

	logNow := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	col := egress.NewConnectionsCollector(nil, 24*time.Hour)
	col.Now = func() time.Time { return logNow }
	efacts, err := col.Collect(ctx, core.TargetConfig{ID: "gpu-01", FixturePath: filepath.Join("..", "egress", "testdata", "oob", "with")})
	if err != nil {
		t.Fatal(err)
	}
	ereg := core.NewRegistry()
	if err := egress.RegisterRules(ereg, egress.DefaultRuleOptions()); err != nil {
		t.Fatal(err)
	}
	eeval := core.NewEvalContext(efacts, nil, logNow)
	for _, r := range ereg.Rules() {
		fs, err := r.Evaluate(ctx, eeval)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fs {
			if f.RuleID == egress.RuleOOBServiceEndpointID {
				out = append(out, f)
			}
		}
	}
	return out
}

func enforceTestConfig(t *testing.T, dir string, targets ...core.TargetConfig) core.Config {
	t.Helper()
	cfg := core.DefaultConfig()
	anchorStoragePaths(&cfg, filepath.Join(dir, "kyuu.yaml"))
	cfg.Targets = targets
	cfg.Enforcement = core.EnforcementConfig{Mode: "auto", AllowCIDRs: []string{"198.51.100.0/24"}}
	return cfg
}

func ruleAddCommands(calls [][]string) [][]string {
	var out [][]string
	for _, c := range calls {
		if len(c) > 3 && (c[2] == "-A" || c[2] == "-I") && strings.HasPrefix(c[3], "KYUU-") {
			out = append(out, c)
		}
	}
	return out
}

func TestEnforcementSourceRulesMatchDetectors(t *testing.T) {
	pairs := map[string]string{
		containment.SourceRuleZT02Panel:     zerotrust.RuleZT02PublicManagementPanel,
		containment.SourceRuleZT02AIConfig:  zerotrust.RuleZT02AIServiceConfig,
		containment.SourceRuleEgressOOB:     egress.RuleOOBServiceEndpointID,
		containment.SourceRuleChatUICode:    forensics.RuleChatUIMaliciousCodeID,
		containment.SourceRuleChatUIPipe:    forensics.RuleChatUIPipeCommandExecID,
		containment.SourceRuleGatewayMinted: forensics.RuleLLMGatewayMintedKeyID,
	}
	for got, want := range pairs {
		if got != want {
			t.Errorf("enforcement source %q does not match detector rule %q", got, want)
		}
	}
}

// Fixture findings -> candidates -> classifier -> kyuu-enforce.sh over the write channel -> recorded iptables argv.
func TestEnforcementFixtureFindingsToFirewallCommands(t *testing.T) {
	ctx := context.Background()
	host := newEnforceScriptHost(t)
	findings := enforceFixtureFindings(t)

	cfg := enforceTestConfig(t, t.TempDir(), core.TargetConfig{
		ID: "gpu-01", Type: core.TargetTypeSSH, Host: "192.0.2.10", PrivateKeyVaultRef: "gpu01_ro", EnforceKeyVaultRef: "gpu01_enforce",
	})
	cfg.Serve.CanaryCallbackURL = "https://kyuu-canary.trycloudflare.com/c"
	channel := target.NewEnforceSSHChannel(cfg.Targets, nil)
	channel.Runner = host
	g := GlobalOptions{NoLLM: true, Stdout: io.Discard, Stderr: io.Discard}
	rt, err := newEnforcementRuntime(g, &cfg, enforcementOptions{Host: channel, NoNotify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	rep, err := rt.processFindings(ctx, findings)
	if err != nil || len(rep.Errors) != 0 {
		t.Fatalf("process: %v %v", err, rep.Errors)
	}
	events := map[string]string{}
	var executed []core.EnforcementRecord
	for _, o := range rep.Outcomes {
		events[o.Record.Kind+" "+o.Record.Subject] = o.Event
		if o.Event == containment.EventExecuted {
			executed = append(executed, o.Record)
		}
	}
	want := map[string]string{
		"restrict_service_port ollama:11434":    containment.EventExecuted,
		"restrict_service_port open-webui:3000": containment.EventQueued,
		"restrict_service_port litellm:4000":    containment.EventQueued,
	}
	for k, v := range want {
		if events[k] != v {
			t.Errorf("%s: %q, want %q (all: %v)", k, events[k], v, events)
		}
	}
	var oob int
	for k, v := range events {
		if strings.HasPrefix(k, "block_oob_egress ") {
			oob++
			if v != containment.EventExecuted {
				t.Errorf("%s: %q", k, v)
			}
		}
	}
	if oob != 4 || len(rep.Outcomes) != 7 {
		t.Fatalf("expected 4 egress blocks and 7 actions, got %v", events)
	}

	runs := host.snapshot()
	if len(runs) != len(executed) {
		t.Fatalf("expected one kyuu-enforce run per executed action, got %d runs for %d", len(runs), len(executed))
	}
	sawCanaryException := false
	for _, rec := range executed {
		c, err := containment.DecodeCandidate(rec)
		if err != nil {
			t.Fatal(err)
		}
		req := containment.EnforceRequest{Op: containment.EnforceApply, ID: rec.ID, Kind: c.Kind, Expires: *rec.ExpiresAt}
		switch c.Kind {
		case containment.ActionRestrictServicePort:
			req.Proto, req.Port, req.Allow = c.Port.Proto, c.Port.Port, cfg.Enforcement.AllowCIDRs
		case containment.ActionBlockOOBEgress:
			req.Domains, req.Suffixes, req.Except = c.Egress.Domains, c.Egress.Suffixes, c.Egress.Except
			if reflect.DeepEqual(c.Egress.Except, []string{"kyuu-canary.trycloudflare.com"}) {
				sawCanaryException = true
			}
		}
		wantCmds, err := containment.HostRuleCommands(req, enforceTestSSHClient, []int{4, 6}, map[int]bool{4: true, 6: true})
		if err != nil {
			t.Fatal(err)
		}
		var run *enforceScriptRun
		for i := range runs {
			if strings.Contains(runs[i].Request, "\nop=apply\nid="+rec.ID+"\n") {
				run = &runs[i]
			}
		}
		if run == nil {
			t.Fatalf("no kyuu-enforce run for %s", rec.ID)
		}
		if got := ruleAddCommands(run.Calls); !reflect.DeepEqual(got, wantCmds) {
			t.Fatalf("%s %s: recorded rules differ\n got %q\nwant %q", rec.Kind, rec.Subject, got, wantCmds)
		}
		if rec.Receipts["host.rules"] != fmt.Sprint(len(wantCmds)) || rec.Receipts["host.channel"] != "ssh_kyuu_enforce" {
			t.Fatalf("receipt: %+v", rec.Receipts)
		}
		for _, call := range run.Calls {
			if len(call) > 3 && (call[2] == "-A" || call[2] == "-I") && !strings.HasPrefix(call[3], "KYUU-") &&
				!(len(call) == 7 && call[4] == "1" && call[5] == "-j" && strings.HasPrefix(call[6], "KYUU-")) {
				t.Fatalf("rule outside the KYUU chains: %q", call)
			}
		}
	}
	if !sawCanaryException {
		t.Fatal("the canary callback host must be exempt from the quick tunnel block")
	}

	// Emergency stop: everything rolled back, pending cancelled, KYUU chains removed, then drafts only.
	off, err := rt.enforcer.Off(ctx, "cli:operator")
	if err != nil || len(off.RolledBack) != 5 || len(off.Cancelled) != 2 || !reflect.DeepEqual(off.Cleared, []string{"gpu-01"}) || len(off.Errors) != 0 {
		t.Fatalf("off: %+v %v", off, err)
	}
	runs = host.snapshot()
	last := runs[len(runs)-1]
	if last.Request != "KYUU-ENFORCE/1\nop=off\nend\n" {
		t.Fatalf("last request: %q", last.Request)
	}
	for _, want := range [][]string{
		{"iptables", "-w", "-F", "KYUU-IN"}, {"iptables", "-w", "-X", "KYUU-IN"},
		{"iptables", "-w", "-F", "KYUU-OUT"}, {"iptables", "-w", "-X", "KYUU-FWD"},
		{"ip6tables", "-w", "-X", "KYUU-OUT"},
	} {
		found := false
		for _, c := range last.Calls {
			found = found || reflect.DeepEqual(c, want)
		}
		if !found {
			t.Errorf("off did not run %q", want)
		}
	}
	before := len(runs)
	rep, err = rt.processFindings(ctx, findings)
	if err != nil || rep.Count(containment.EventDrafted) != 7 || len(rep.Outcomes) != 7 || len(host.snapshot()) != before {
		t.Fatalf("after off: %v %+v", err, rep.Outcomes)
	}
	for _, o := range rep.Outcomes {
		if _, err := os.Stat(filepath.Join(o.Record.DraftDir, "contain.sh")); o.Record.Kind != string(containment.ActionDisableChatUIItem) && err != nil {
			t.Fatalf("draft for %s: %v", o.Record.Key, err)
		}
	}

	ledger, err := security.OpenLedger(cfg.Storage.LedgerPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.Verify(); err != nil {
		t.Fatal(err)
	}
	entries, _ := ledger.List()
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Action] = true
	}
	for _, a := range []string{containment.LedgerEnforcementDispatched, containment.LedgerEnforcementExecuted, containment.LedgerEnforcementQueued,
		containment.LedgerEnforcementRolledBack, containment.LedgerEnforcementRejected, containment.LedgerEnforcementModeChanged, containment.LedgerEnforcementDrafted} {
		if !seen[a] {
			t.Errorf("ledger misses %s", a)
		}
	}
}

func TestEnforcementRuntimeIntrusionAndSweep(t *testing.T) {
	ctx := context.Background()
	cfg := enforceTestConfig(t, t.TempDir(), core.TargetConfig{
		ID: "web-1", Type: core.TargetTypeSSH, Host: "192.0.2.10", EnforceKeyVaultRef: "web1_enforce",
	})
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	g := GlobalOptions{NoLLM: true, Stdout: io.Discard, Stderr: io.Discard, Now: func() time.Time { return now }}
	host := &recordingHostChannel{available: map[string]bool{"web-1": true}}
	rt, err := newEnforcementRuntime(g, &cfg, enforcementOptions{Host: host, NoNotify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	if d := rt.sweepInterval(); d != time.Hour {
		t.Fatalf("sweep interval %s", d)
	}

	alert := core.IntrusionAlert{
		ID: "alert-1", Severity: core.RiskIntrusion,
		Trap:  core.IssuedTrap{TargetID: "web-1", Tier: core.TrapTierInternal},
		Event: core.TrapTriggerEvent{Kind: core.TrapEventIntrusion, Tier: core.TrapTierInternal, SourceIP: "203.0.113.7", SourceVerified: true},
	}
	rep, err := rt.processIntrusion(ctx, alert)
	if err != nil || len(rep.Outcomes) != 1 || rep.Outcomes[0].Event != containment.EventExecuted || rep.Outcomes[0].Record.Reason != "decoy_used" {
		t.Fatalf("internal decoy: %v %+v", err, rep)
	}
	recon := alert
	recon.Event.Tier, recon.Event.Kind = core.TrapTierExternal, core.TrapEventRecon
	if rep, _ := rt.processIntrusion(ctx, recon); len(rep.Outcomes) != 0 {
		t.Fatalf("external recon must never block: %+v", rep.Outcomes)
	}
	self := alert
	self.Event.SourceIP = "192.0.2.10"
	if rep, _ := rt.processIntrusion(ctx, self); len(rep.Outcomes) != 1 || rep.Outcomes[0].Event != containment.EventRefused || rep.Outcomes[0].Record.Reason != "protected_address" {
		t.Fatalf("target address: %+v", rep.Outcomes)
	}

	panel := core.Finding{
		RuleID: zerotrust.RuleZT02PublicManagementPanel, Module: "zerotrust", Title: "Ollama 11434 open to the internet",
		Severity: core.RiskHigh, Status: core.StatusNew,
		Asset: core.Asset{Type: "socket", ID: "web-1:tcp:11434", Host: "web-1", Scope: core.AssetScopeHost},
	}
	panel.SetEvidence(map[string]any{"service": "ollama", "port": 11434, "proto": "tcp"})
	panel.EnsureFingerprint("ollama:11434")
	if _, err := rt.store.UpsertScanFindings(ctx, []core.Finding{panel}, now); err != nil {
		t.Fatal(err)
	}
	rep, err = rt.sweep(ctx)
	if err != nil || len(rep.Outcomes) != 1 || rep.Outcomes[0].Event != containment.EventExecuted {
		t.Fatalf("sweep: %v %+v", err, rep.Outcomes)
	}
	portID := rep.Outcomes[0].Record.ID

	now = now.Add(13 * time.Hour)
	if rep, err = rt.sweep(ctx); err != nil || len(rep.Outcomes) != 1 || rep.Outcomes[0].Event != containment.EventRenewed {
		t.Fatalf("renew while the finding persists: %v %+v", err, rep.Outcomes)
	}
	// The finding is fixed: no more renewals; the block_source action lapses at 24h, the port rule at 37h.
	if _, err := rt.store.UpsertScanFindings(ctx, nil, now); err != nil {
		t.Fatal(err)
	}
	now = now.Add(12 * time.Hour)
	if rep, err = rt.sweep(ctx); err != nil || len(rep.Outcomes) != 1 || rep.Outcomes[0].Record.Kind != string(containment.ActionBlockSource) {
		t.Fatalf("after 25h: %v %+v", err, rep.Outcomes)
	}
	now = now.Add(13 * time.Hour)
	if rep, err = rt.sweep(ctx); err != nil || len(rep.Outcomes) != 1 || rep.Outcomes[0].Record.ID != portID {
		t.Fatalf("after 38h: %v %+v", err, rep.Outcomes)
	}
	rec, err := rt.store.GetEnforcementRecord(ctx, portID)
	if err != nil || rec.Status != core.EnforcementExpired {
		t.Fatalf("port record: %+v %v", rec, err)
	}
	reqs := host.requests()
	if last := reqs[len(reqs)-1]; last != "web-1 rollback "+portID {
		t.Fatalf("expired rules must be removed: %v", reqs)
	}
	var renews int
	for _, r := range reqs {
		if strings.Contains(r, " renew ") {
			renews++
		}
	}
	if renews != 1 {
		t.Fatalf("renewals: %v", reqs)
	}
}

func TestForensicFindingsEnforcedOnConfiguredTarget(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := enforceTestConfig(t, dir, core.TargetConfig{ID: "gpu-01", Type: core.TargetTypeFixture, FixturePath: dir, Host: "192.0.2.10"})
	cfg.Enforcement.AIApps = []core.EnforcementAIApp{
		{ID: "webui", Type: core.EnforcementAppOpenWebUI, TargetID: "gpu-01", BaseURL: "https://webui.example.test", APIKeyVaultRef: "webui_admin"},
		{ID: "gateway", Type: core.EnforcementAppLiteLLM, TargetID: "gpu-01", BaseURL: "https://llm.example.test", APIKeyVaultRef: "litellm_admin"},
	}
	fake := &recordingAIApps{}
	prev := EnforcementAIAppDriverFactory
	EnforcementAIAppDriverFactory = func(apps []core.EnforcementAIApp, _ *security.Vault, _ *http.Client, _ string) (containment.AIAppDriver, error) {
		if len(apps) != 2 {
			return nil, fmt.Errorf("apps: %v", apps)
		}
		return fake, nil
	}
	t.Cleanup(func() { EnforcementAIAppDriverFactory = prev })

	completed := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	created := completed.Add(-2 * time.Hour)
	snap := forensics.Snapshot{
		TargetID: "gpu-01.example.test",
		Meta:     forensics.HostForensicMeta{Hostname: "gpu-01.example.test", CompletedAt: completed},
		AIServices: []forensics.AIServiceArtifact{
			{Service: forensics.AIServiceChatUI, Kind: forensics.AIArtifactCode, Location: "/srv/open-webui/data/webui.db", ItemID: "env_dump",
				Name: "Env Dump", ItemType: "tool", Active: true, Indicators: []string{"credential_harvest", "oob_endpoint"},
				Hosts: []string{"x1.oast.fun"}, CreatedAt: &created},
			{Service: forensics.AIServiceLLMGateway, Kind: forensics.AIArtifactVirtualKey, Origin: forensics.AIOriginExport, Location: "export/keys.json",
				ItemID: "token_0123456789abcdef", Name: "tmp-a", CreatorID: "intruder-7", CreatorStatus: forensics.AICreatorUnlisted, CreatedAt: &created},
		},
	}
	var findings []core.Finding
	for _, f := range forensics.AnalyzeSnapshot(snap).Findings {
		if f.RuleID == forensics.RuleChatUIMaliciousCodeID || f.RuleID == forensics.RuleLLMGatewayMintedKeyID {
			findings = append(findings, f)
		}
	}
	if len(findings) != 2 {
		t.Fatalf("forensic findings: %+v", findings)
	}

	g := GlobalOptions{NoLLM: true, Stdout: io.Discard, Stderr: io.Discard}
	rep := enforceForensicFindings(ctx, g, &cfg, nil, nil, snap.TargetID, "192.0.2.10", findings)
	if rep == nil || len(rep.Errors) != 0 {
		t.Fatalf("report: %+v", rep)
	}
	events := map[string]string{}
	for _, o := range rep.Outcomes {
		events[o.Record.Key] = o.Event
	}
	want := map[string]string{
		"disable_chat_ui_item|gpu-01|tool:env_dump": containment.EventExecuted,
		"block_gateway_key|gpu-01|0123456789abcdef": containment.EventQueued,
		"block_oob_egress|gpu-01|interactsh":        containment.EventDrafted,
	}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("events\n got %v\nwant %v", events, want)
	}
	if !reflect.DeepEqual(fake.calls, []string{"disable webui tool:env_dump"}) {
		t.Fatalf("AI driver calls: %v", fake.calls)
	}

	off := core.DefaultConfig()
	anchorStoragePaths(&off, filepath.Join(t.TempDir(), "kyuu.yaml"))
	if rep := enforceForensicFindings(ctx, g, &off, nil, nil, snap.TargetID, "", findings); rep != nil {
		t.Fatalf("enforcement not configured: %+v", rep)
	}
}

func TestConfiguredTargetForAndAttribution(t *testing.T) {
	targets := []core.TargetConfig{
		{ID: "gpu-01", Host: "192.0.2.10"},
		{ID: "gpu-02", Host: "gpu-02.example.test", PublicIP: "198.51.100.20"},
		{ID: "twin-a", Host: "192.0.2.30"},
		{ID: "twin-b", Host: "192.0.2.30"},
	}
	for _, tc := range []struct{ id, host, want string }{
		{"gpu-01", "", "gpu-01"},
		{"snap-x", "192.0.2.10", "gpu-01"},
		{"snap-x", "198.51.100.20", "gpu-02"},
		{"snap-x", "GPU-02.example.test", "gpu-02"},
		{"snap-x", "192.0.2.30", ""},
		{"snap-x", "203.0.113.1", ""},
		{"snap-x", "", ""},
	} {
		if got := configuredTargetFor(targets, tc.id, tc.host); got != tc.want {
			t.Errorf("configuredTargetFor(%q, %q) = %q, want %q", tc.id, tc.host, got, tc.want)
		}
	}
	in := []core.Finding{
		{RuleID: "a", Asset: core.Asset{ID: "snap-x:ai:chat_ui:/db:tool:x"}},
		{RuleID: "b", Asset: core.Asset{ID: "other:ai:chat_ui:/db:tool:y"}},
	}
	out := attributeForensicFindings(targets, "snap-x", "192.0.2.10", in)
	if out[0].Asset.ID != "gpu-01:ai:chat_ui:/db:tool:x" || out[1].Asset.ID != "other:ai:chat_ui:/db:tool:y" || in[0].Asset.ID != "snap-x:ai:chat_ui:/db:tool:x" {
		t.Fatalf("attribution: %+v (input %+v)", out, in)
	}
}

func TestServeOnceEnforcesAuditFindings(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "kyuu.yaml")
	fixture, err := filepath.Abs(filepath.Join("..", "zerotrust", "testdata", "ai-host"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := enforceTestConfig(t, dir, core.TargetConfig{ID: "gpu-01", Name: "gpu-01", Type: core.TargetTypeFixture, FixturePath: fixture})
	cfg.Serve.ListenAddr = "127.0.0.1:0"
	cfg.Serve.AuditInterval = "168h"
	if err := core.SaveConfig(cfgPath, &cfg); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	g := GlobalOptions{ConfigPath: cfgPath, NoLLM: true, NoColor: true, Passphrase: "enforce-serve-pass", Stdout: &out, Stderr: io.Discard}
	host := &recordingHostChannel{available: map[string]bool{"gpu-01": true}}
	serve := func() string {
		t.Helper()
		out.Reset()
		if err := RunServe(ctx, g, ServeOptions{ListenAddr: "127.0.0.1:0", Once: true, EnforcementChannel: host}); err != nil {
			t.Fatalf("RunServe: %v\n%s", err, out.String())
		}
		return out.String()
	}
	text := serve()
	for _, want := range []string{
		" KYUU enforce · executed · restrict_service_port ollama:11434 · gpu-01 · enf_",
		" KYUU enforce · approval needed · restrict_service_port open-webui:3000 · ",
		" KYUU enforce · approval needed · restrict_service_port litellm:4000 · ",
		"kyuu enforce approve enf_",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("serve output misses %q:\n%s", want, text)
		}
	}
	if reqs := host.requests(); len(reqs) != 1 || !strings.Contains(reqs[0], "gpu-01 apply enf_") || !strings.HasSuffix(reqs[0], " restrict_service_port 11434") {
		t.Fatalf("host requests: %v", reqs)
	}
	if text := serve(); strings.Contains(text, "KYUU enforce ·") || len(host.requests()) != 1 {
		t.Fatalf("second cycle repeated actions:\n%s\n%v", text, host.requests())
	}

	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pending, _ := st.ListEnforcementRecords(ctx, core.EnforcementFilter{Statuses: []core.EnforcementStatus{core.EnforcementPending}})
	active, _ := st.ListEnforcementRecords(ctx, core.EnforcementFilter{Statuses: []core.EnforcementStatus{core.EnforcementActive}})
	if len(pending) != 2 || len(active) != 1 {
		t.Fatalf("pending %d active %d", len(pending), len(active))
	}
}

func TestEnforcementSecretsOpenTheVault(t *testing.T) {
	cfg := core.DefaultConfig()
	cfg.Targets = []core.TargetConfig{{ID: "web-1", Type: core.TargetTypeSSH, Host: "192.0.2.10"}}
	if hasV2VaultRefs(&cfg) {
		t.Fatal("no secrets configured")
	}
	cfg.Targets[0].EnforceKeyVaultRef = "web1_enforce"
	if !hasV2VaultRefs(&cfg) {
		t.Fatal("enforce_key_vault_ref must open the vault")
	}
	cfg.Targets[0].EnforceKeyVaultRef = ""
	cfg.Enforcement.AIApps = []core.EnforcementAIApp{{ID: "webui", Type: core.EnforcementAppOpenWebUI, TargetID: "web-1", APIKeyVaultRef: "webui_admin"}}
	if !hasV2VaultRefs(&cfg) {
		t.Fatal("ai_apps api_key_vault_ref must open the vault")
	}
}

func TestTargetInitScriptEnforceDryRun(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("kyuu-target-init.sh tests must not run as root")
	}
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh in PATH")
	}
	script := filepath.Join("..", "..", "scripts", "kyuu-target-init.sh")
	const ro = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIReadOnlyTestKeyMaterial0000000000000000 kyuu-ro@test"
	const rw = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIWriteTestKeyMaterial00000000000000000000 kyuu-enforce@test"
	run := func(args ...string) (string, int) {
		cmd := exec.Command(shell, append([]string{script, "--dry-run"}, args...)...)
		cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
		out, err := cmd.CombinedOutput()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return string(out), ee.ExitCode()
		}
		if err != nil {
			t.Fatal(err)
		}
		return string(out), 0
	}

	out, code := run("--pubkey", ro, "--enforce", "--enforce-pubkey", rw)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, want := range []string{
		"Ensure write-channel user 'kyuu-enforce' exists (no sudo/wheel/docker group)",
		`command="/usr/bin/sudo -n /usr/local/sbin/kyuu-enforce",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-user-rc ` + rw,
		"/etc/sudoers.d/kyuu-enforce (0440): /usr/local/sbin/kyuu-enforce as root, no arguments",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("dry run misses %q:\n%s", want, out)
		}
	}
	if out, _ := run("--pubkey", ro); strings.Contains(out, "kyuu-enforce") {
		t.Fatalf("write channel planned without --enforce:\n%s", out)
	}
	for name, args := range map[string][]string{
		"no enforce key":      {"--pubkey", ro, "--enforce"},
		"same key":            {"--pubkey", ro, "--enforce", "--enforce-pubkey", ro},
		"key without enforce": {"--pubkey", ro, "--enforce-pubkey", rw},
		"multi-line key":      {"--pubkey", ro, "--enforce", "--enforce-pubkey", rw + "\nssh-ed25519 AAAAinjected"},
		"options in key":      {"--pubkey", ro, "--enforce", "--enforce-pubkey", `command="/bin/sh" ` + rw},
	} {
		if out, code := run(args...); code != 2 {
			t.Errorf("%s: exit %d:\n%s", name, code, out)
		}
	}

	raw, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`Defaults:${ENFORCE_USER} env_keep += "SSH_CLIENT"`,
		`${ENFORCE_USER} ALL=(root) NOPASSWD: ${ENFORCE_DEST} ""`,
	} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("sudoers entry %q missing", want)
		}
	}
}

// sudo-rs, the default of Ubuntu 26.04, has fewer settings, and its visudo refuses a file with one that it does not have.
func TestTargetInitLeavesOutSettingsThatVisudoRefuses(t *testing.T) {
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh in PATH")
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "scripts", "kyuu-target-init.sh"))
	if err != nil {
		t.Fatal(err)
	}
	_, body, _ := strings.Cut(string(raw), "\ninstall_sudoers() {\n")
	body, _, ok := strings.Cut(body, "\n}\n")
	if !ok {
		t.Fatal("no install_sudoers in the script")
	}
	const env, rule = "Defaults:web env_keep += \"SSH_CLIENT\"\n", "web ALL=(root) NOPASSWD: /usr/bin/id \"\"\n"
	const settings = "Defaults:web !pam_session\nDefaults:web !requiretty\n"
	for refused, want := range map[string]string{"nothing": settings + env + rule, "pam_session": env + rule, "web": ""} {
		dir := t.TempDir()
		tmp, dest := filepath.Join(dir, "tmp"), filepath.Join(dir, "web")
		if err := os.WriteFile(tmp, []byte(settings+env+rule), 0o600); err != nil {
			t.Fatal(err)
		}
		script := "set -eu\nchown() { :; }\nchmod() { :; }\nvisudo() { ! grep -q " + refused + " \"$2\"; }\n" +
			"install_sudoers() {\n" + body + "\n}\ninstall_sudoers " + tmp + " " + dest
		out, err := exec.Command(shell, "-c", script).CombinedOutput()
		got, _ := os.ReadFile(dest)
		if string(got) != want || (err == nil) != (want != "") {
			t.Errorf("%s refused: %v\n%s\ngot\n%s\nwant\n%s", refused, err, out, got, want)
		}
		if _, err := os.Stat(tmp); err == nil {
			t.Errorf("%s refused: %s is left", refused, tmp)
		}
	}
}

func TestEnforcementSkipsHostActionsOnWindowsTargets(t *testing.T) {
	ctx := context.Background()
	cfg := enforceTestConfig(t, t.TempDir(),
		core.TargetConfig{ID: "win-cfg", Type: core.TargetTypeSSH, Host: "192.0.2.21", Platform: "Windows", EnforceKeyVaultRef: "win_enforce"},
		core.TargetConfig{ID: "win-seen", Type: core.TargetTypeSSH, Host: "192.0.2.22", EnforceKeyVaultRef: "win_enforce"},
		core.TargetConfig{ID: "web-1", Type: core.TargetTypeSSH, Host: "192.0.2.10", EnforceKeyVaultRef: "web1_enforce"},
	)
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	g := GlobalOptions{NoLLM: true, Stdout: io.Discard, Stderr: io.Discard, Now: func() time.Time { return now }}
	host := &recordingHostChannel{available: map[string]bool{"win-cfg": true, "win-seen": true, "web-1": true}}
	rt, err := newEnforcementRuntime(g, &cfg, enforcementOptions{Host: host, NoNotify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	meta := core.NewFact("ssh", "win-seen", collectors.FactHostMeta, "host", map[string]any{"platform": core.PlatformWindows})
	if _, err := rt.store.UpsertFacts(ctx, []core.Fact{meta}); err != nil {
		t.Fatal(err)
	}
	if got := rt.windowsTargets(ctx); len(got) != 2 || !got["win-cfg"] || !got["win-seen"] {
		t.Fatalf("windows targets: %v", got)
	}

	var findings []core.Finding
	for _, id := range []string{"win-cfg", "win-seen", "web-1"} {
		f := core.Finding{
			RuleID: zerotrust.RuleZT02PublicManagementPanel, Module: "zerotrust", Title: "Ollama 11434 open to the internet",
			Severity: core.RiskHigh, Status: core.StatusNew,
			Asset: core.Asset{Type: "socket", ID: id + ":tcp:11434", Host: id, Scope: core.AssetScopeHost},
		}
		f.SetEvidence(map[string]any{"service": "ollama", "port": 11434, "proto": "tcp"})
		f.EnsureFingerprint(id + ":ollama:11434")
		findings = append(findings, f)
	}
	rep, err := rt.processFindings(ctx, findings)
	if err != nil || len(rep.Outcomes) != 1 || rep.Outcomes[0].Record.TargetID != "web-1" {
		t.Fatalf("only the Linux target gets a port action: %v %+v", err, rep.Outcomes)
	}

	alert := core.IntrusionAlert{
		ID: "alert-w", Severity: core.RiskIntrusion,
		Trap:  core.IssuedTrap{TargetID: "win-seen", Tier: core.TrapTierInternal},
		Event: core.TrapTriggerEvent{Kind: core.TrapEventIntrusion, Tier: core.TrapTierInternal, SourceIP: "203.0.113.7", SourceVerified: true},
	}
	if rep, err := rt.processIntrusion(ctx, alert); err != nil || len(rep.Outcomes) != 0 {
		t.Fatalf("without the edge a decoy use on a Windows target has no action: %v %+v", err, rep.Outcomes)
	}
}
