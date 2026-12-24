package app

import (
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestEnforceTextsNameTheOwner(t *testing.T) {
	at := time.Date(2026, 12, 8, 9, 30, 0, 0, time.UTC)
	key := core.Owner{Address: "203.0.113.7", How: core.OwnerByKey, Account: "deploy", Server: "web", LastSeen: at}
	const login = "203.0.113.7 · SSH login with a key on web as deploy, last 2026-12-08 09:30 UTC"
	recs := []core.EnforcementRecord{
		{ID: "enf_1", Status: core.EnforcementPending, Subject: "203.0.113.0/26", Owner: &key},
		{ID: "enf_2", Status: core.EnforcementActive, Subject: "203.0.113.7", Owner: &key}, // a person has decided
		{ID: "enf_3", Status: core.EnforcementApplying, Subject: "203.0.113.9", Trial: &core.EnforcementTrial{}},
	}
	if got := renderAgainstOwner(recs); got != " enf_1 · one of your addresses: "+login+"\n" {
		t.Errorf("%q", got)
	}
	if got := renderEnforceList(recs); !strings.Contains(got, "applying (trial)") {
		t.Errorf("%s", got)
	}

	checks := []containment.ServerCheck{
		{Server: "web", At: at, LoginsAt: at}, {Server: "old", At: at, LoginsError: "the journal of sshd could not be read"},
		{Server: "gone", Error: "no answer"}, {Server: "new"},
	}
	want := " " + login + "\n Logins not read · old · the journal of sshd could not be read\n Logins not read · gone · no answer\n Logins not read · new · not read yet\n"
	if got := renderEnforceOwners([]core.Owner{key}, checks); got != want {
		t.Errorf("%q", got)
	}
	if got := renderServerCheck(checks[1]); !strings.Contains(got, "differ 0") || !strings.Contains(got, "logins not read: the journal") {
		t.Errorf("%q", got)
	}
}
