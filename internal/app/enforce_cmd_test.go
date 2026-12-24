package app

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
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

	checks := []containment.ServerCheck{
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
