package app

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
)

func TestEnforceTextsNameTheOwner(t *testing.T) {
	at := time.Date(2026, 12, 8, 9, 30, 0, 0, time.UTC)
	key := core.Owner{Address: "203.0.113.7", How: core.OwnerByKey, Account: "deploy", Server: "web", LastSeen: at}
	many := core.Owner{Address: "203.0.113.8", How: core.SeenVisitors, LastSeen: at}
	const login, visitors = "SSH login with a key on web as deploy, last 2026-12-08 09:30 UTC", "visitors of a website come from it, last 2026-12-08 09:30 UTC"
	recs := []core.EnforcementRecord{
		{ID: "enf_1", Status: core.EnforcementPending, Subject: "203.0.113.0/26", Owner: &key},
		{ID: "enf_2", Status: core.EnforcementActive, Subject: "203.0.113.7", Owner: &key}, // a person has decided
		{ID: "enf_3", Status: core.EnforcementApplying, Subject: "203.0.113.9", Trial: &core.EnforcementTrial{}},
		{ID: "enf_4", Status: core.EnforcementPending, Subject: "203.0.113.8", Owner: &many},
	}
	if got := renderAgainstOwner(recs); got != " enf_1 · 203.0.113.7 · an address of the owner, "+login+"\n enf_4 · 203.0.113.8 · "+visitors+"\n" {
		t.Errorf("%q", got)
	}
	if got := renderEnforceList(recs); !strings.Contains(got, "applying (trial)") {
		t.Errorf("%s", got)
	}

	checks := []core.ServerCheck{
		{Server: "web", At: at, LoginsAt: at}, {Server: "old", At: at, LoginsError: "the journal of sshd could not be read"},
		{Server: "gone", Error: "no answer"}, {Server: "new"},
	}
	want := " 203.0.113.7 · " + login + "\n 203.0.113.8 · " + visitors + "\n Logins not read · old · the journal of sshd could not be read\n Logins not read · gone · no answer\n Logins not read · new · not read yet\n"
	if got := renderEnforceOwners([]core.Owner{key, many}, checks); got != want {
		t.Errorf("%q", got)
	}
	if got := renderServerCheck(checks[1]); !strings.Contains(got, "differ 0") || !strings.Contains(got, "logins not read: the journal") {
		t.Errorf("%q", got)
	}
}

func TestRollbackOfAMistakeIsCounted(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	cfg := enforceTestConfig(t, dir, core.TargetConfig{ID: "web", Type: core.TargetTypeSSH, Host: "192.0.2.10"})
	path := filepath.Join(dir, "kyuu.yaml")
	if err := core.SaveConfig(path, &cfg); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	host := &recordingHostChannel{available: map[string]bool{"web": true}}
	g := GlobalOptions{ConfigPath: path, NoLLM: true, Stdout: &out, Stderr: &out}
	rt, err := newEnforcementRuntime(g, &cfg, enforcementOptions{Host: host, NoNotify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	for i, addr := range []string{"203.0.113.7", "203.0.113.8"} {
		rep, err := rt.processIntrusion(ctx, core.IntrusionAlert{
			ID: "alert-" + addr, Severity: core.RiskIntrusion,
			Trap:  core.IssuedTrap{TargetID: "web", Tier: core.TrapTierInternal},
			Event: core.TrapTriggerEvent{Kind: core.TrapEventIntrusion, Tier: core.TrapTierInternal, SourceIP: addr, SourceVerified: true},
		})
		if err != nil || len(rep.Outcomes) != 1 || rep.Outcomes[0].Event != containment.EventExecuted {
			t.Fatalf("%v %+v", err, rep.Outcomes)
		}
		rec, err := RunEnforceRollback(ctx, g, rep.Outcomes[0].Record.ID, EnforceOptions{Host: host, Mistake: i == 0})
		if err != nil || rec.Status != core.EnforcementRolledBack || rec.Wrong() != (i == 0) {
			t.Fatalf("%v %+v", err, rec)
		}
	}
	out.Reset()
	if _, err := RunEnforceStatus(ctx, g, EnforceOptions{Host: host}); err != nil || !strings.Contains(out.String(), "Without a person, last 30 days · 2, wrong 1\n") {
		t.Fatalf("%v\n%s", err, out.String())
	}
}

// KYUU does not change the settings of pf, so it says how a person does.
func TestHowPFReadsTheRulesIsPrinted(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	cfg := enforceTestConfig(t, dir, core.TargetConfig{ID: "mac", Type: core.TargetTypeLocal})
	path := filepath.Join(dir, "kyuu.yaml")
	if err := core.SaveConfig(path, &cfg); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	host := containment.NewLocalHostChannel(containment.LocalHostChannelConfig{TargetIDs: []string{"mac"}, OS: "darwin",
		Run: func(_ context.Context, _ string, argv ...string) (string, error) {
			if slices.Contains(argv, "info") {
				return "Status: Disabled\n", nil
			}
			return "", nil
		}})
	g := GlobalOptions{ConfigPath: path, NoLLM: true, Stdout: &out, Stderr: &out}
	rt, err := newEnforcementRuntime(g, &cfg, enforcementOptions{Host: host, NoNotify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	rep, err := rt.processIntrusion(ctx, core.IntrusionAlert{
		ID: "alert-1", Severity: core.RiskIntrusion,
		Trap:  core.IssuedTrap{TargetID: "mac", Tier: core.TrapTierInternal},
		Event: core.TrapTriggerEvent{Kind: core.TrapEventIntrusion, Tier: core.TrapTierInternal, SourceIP: "203.0.113.7", SourceVerified: true},
	})
	if err != nil || len(rep.Outcomes) != 1 || rep.Outcomes[0].Event != containment.EventQueued {
		t.Fatalf("%v %+v", err, rep.Outcomes)
	}
	_, err = RunEnforceApprove(ctx, g, rep.Outcomes[0].Record.ID, EnforceOptions{Host: host})
	if !errors.Is(err, containment.ErrPFNotInUse) {
		t.Fatal(err)
	}
	do, undo := containment.PFSetup()
	for _, command := range append(do, undo...) {
		if !strings.Contains(out.String(), "\n   "+command+"\n") {
			t.Errorf("lacks %q\n%s", command, out.String())
		}
	}
	var coded *dashboard.CodedError
	if !errors.As(codedEnforcementError(err), &coded) || coded.Code != dashboard.CodePF {
		t.Errorf("the page says %+v", coded)
	}
}

// The emergency stop is needed most when something else is broken too.
func TestStopWorksWhenLittleElseDoes(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	t.Setenv("KYUU_PASSPHRASE", "")
	cfg := enforceTestConfig(t, dir, core.TargetConfig{ID: "web", Type: core.TargetTypeSSH, Host: "192.0.2.10", EnforceKeyVaultRef: "web_enforce"})
	path := filepath.Join(dir, "kyuu.yaml")
	if err := core.SaveConfig(path, &cfg); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	host := &recordingHostChannel{available: map[string]bool{"web": true}}
	g := GlobalOptions{ConfigPath: path, NoLLM: true, NonInteractive: true, Stdout: &out, Stderr: &out}
	attack := func(addr string) containment.EnforcementReport {
		t.Helper()
		rt, err := newEnforcementRuntime(g, &cfg, enforcementOptions{Host: host, NoNotify: true})
		if err != nil {
			t.Fatal(err)
		}
		defer rt.Close()
		rep, _ := rt.processIntrusion(ctx, core.IntrusionAlert{
			ID: "alert-" + addr, Severity: core.RiskIntrusion,
			Trap:  core.IssuedTrap{TargetID: "web", Tier: core.TrapTierInternal},
			Event: core.TrapTriggerEvent{Kind: core.TrapEventIntrusion, Tier: core.TrapTierInternal, SourceIP: addr, SourceVerified: true},
		})
		return rep
	}
	attack("203.0.113.7")
	if len(host.rules["web"]) != 1 {
		t.Fatalf("not blocked: %v", host.reqs)
	}

	// The vault cannot be opened and somebody has changed the ledger.
	raw, err := os.ReadFile(cfg.Storage.LedgerPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(
		os.WriteFile(cfg.Storage.LedgerPath, bytes.Replace(raw, []byte("203.0.113.7"), []byte("203.0.113.9"), 1), 0o600),
		os.WriteFile(cfg.Storage.VaultPath, []byte("no vault"), 0o600),
	); err != nil {
		t.Fatal(err)
	}
	if attack("203.0.113.8"); len(host.rules["web"]) != 1 {
		t.Errorf("a new block without a ledger: %v", host.reqs)
	}
	out.Reset()
	if _, err := RunEnforceOff(ctx, g, EnforceOptions{Host: host}); err != nil || len(host.rules["web"]) != 0 || !strings.Contains(out.String(), "Enforcement off") {
		t.Errorf("%v %v\n%s", err, host.rules, out.String())
	}

	// The records cannot be opened either.
	host.reqs = nil
	if err := errors.Join(os.Remove(cfg.Storage.DBPath), os.Mkdir(cfg.Storage.DBPath, 0o700)); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if _, err := RunEnforceOff(ctx, g, EnforceOptions{Host: host}); err == nil || len(host.reqs) != 1 || !strings.Contains(out.String(), "not off") {
		t.Errorf("%v %v\n%s", err, host.reqs, out.String())
	}
}
