package cloud

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/llm"
)

var signInBase = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

const (
	browser = "Office 365 Exchange Online · Browser · Windows10 · Edge 126"
	tool    = "Azure CLI · Mobile Apps and Desktop clients · Linux · Python Requests 2.32"
)

func defaultSignInSettings(t *testing.T) core.IdPSignInSettings {
	t.Helper()
	set, err := core.IdPSignInLogsConfig{}.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// at returns a time after signInBase.
func at(d time.Duration) time.Time { return signInBase.Add(d) }

func userEvent(when time.Time, addr, user, client string, outcome signInOutcome) signInEvent {
	e := signInEvent{at: when, user: user, userID: "id-" + user, name: user, client: client, outcome: outcome, code: "50126"}
	switch outcome {
	case signInSucceeded:
		e.code = "0"
	case signInAccepted:
		e.code = "50076"
	}
	e.addr, e.group = signInSource(addr)
	return e
}

func appEvent(when time.Time, addr, app string, outcome signInOutcome) signInEvent {
	e := userEvent(when, addr, app, "", outcome)
	if outcome == signInFailed {
		e.code = "7000215"
	}
	return e
}

func user(i int) string { return fmt.Sprintf("user%04d@example.com", i) }

// spray returns n failures over the first users users, one every gap.
func spray(start time.Time, addr string, n, users int, gap time.Duration) []signInEvent {
	var out []signInEvent
	for i := range n {
		out = append(out, userEvent(start.Add(time.Duration(i)*gap), addr, user(i%users), tool, signInFailed))
	}
	return out
}

// office returns ordinary traffic behind one egress address: users people sign in over 90 minutes, and
// every typoEvery-th mistypes once and signs in 20 seconds later.
func office(start time.Time, addr string, users, typoEvery int) []signInEvent {
	var out []signInEvent
	for i := range users {
		when := start.Add(time.Duration(i) * 90 * time.Minute / time.Duration(users))
		if i%typoEvery == 0 {
			out = append(out, userEvent(when, addr, user(i), browser, signInFailed))
			when = when.Add(20 * time.Second)
		}
		out = append(out, userEvent(when, addr, user(i), browser, signInSucceeded))
	}
	return out
}

func signInFindingsFor(t *testing.T, data signInData, set core.IdPSignInSettings) ([]core.Finding, []core.Fact) {
	t.Helper()
	if data.since.IsZero() {
		data.since = signInBase
	}
	facts := detectSignInThreats(data, set).facts(CollectorIDEntraSignIns, "entra_id:tenant:sign_in_logs",
		map[string]any{"provider": "entra_id", "tenant_id": "tenant", "lookback_hours": 24})
	eval := core.NewEvalContext(facts, nil, at(24*time.Hour))
	var out []core.Finding
	for _, r := range SignInRules() {
		fs, err := r.Evaluate(t.Context(), eval)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, fs...)
	}
	for _, f := range facts {
		for k, v := range f.Data {
			if s := fmt.Sprint(v); strings.Contains(s, "REDACTED") {
				t.Errorf("fact %s key %s is redacted: %s", f.Kind, k, s)
			}
		}
	}
	return out, facts
}

// summary lists "rule severity asset" for every finding.
func summary(findings []core.Finding) []string {
	out := []string{}
	for _, f := range findings {
		out = append(out, fmt.Sprintf("%s %s %s", f.RuleID, f.Severity, f.Asset.Name))
	}
	return out
}

func wantFindings(t *testing.T, got []core.Finding, want ...string) {
	t.Helper()
	if s := summary(got); !slices.Equal(s, append([]string{}, want...)) {
		t.Fatalf("findings:\n  %s\nwant:\n  %s", strings.Join(s, "\n  "), strings.Join(want, "\n  "))
	}
}

func TestSignInSprayFromOneSource(t *testing.T) {
	set := defaultSignInSettings(t)
	for name, tc := range map[string]struct {
		events []signInEvent
		want   []string
	}{
		"burst": {spray(at(20*time.Hour), "203.0.113.9", 60, 30, time.Second), []string{"idp.password_spray HIGH 203.0.113.9"}},
		"burst of 20 users at the threshold gap": {spray(at(20*time.Hour), "203.0.113.9", 20, 20, 2*time.Second),
			[]string{"idp.password_spray HIGH 203.0.113.9"}},
		"200 attempts an hour, one every 15 seconds": {spray(at(20*time.Hour), "203.0.113.9", 240, 40, 15*time.Second),
			[]string{"idp.password_spray HIGH 203.0.113.9"}},
		"19 users":                     {spray(at(20*time.Hour), "203.0.113.9", 95, 19, time.Second), nil},
		"one attempt every minute":     {spray(at(10*time.Hour), "203.0.113.9", 300, 40, time.Minute), nil},
		"one user, thousands of tries": {spray(at(20*time.Hour), "203.0.113.9", 3000, 1, time.Second), nil},
	} {
		t.Run(name, func(t *testing.T) {
			got, _ := signInFindingsFor(t, signInData{users: tc.events}, set)
			wantFindings(t, got, tc.want...)
		})
	}

	t.Run("small group of sources", func(t *testing.T) {
		events := spray(at(20*time.Hour), "203.0.113.9", 60, 60, time.Second)
		for i := range events {
			events[i].addr, events[i].group = signInSource(fmt.Sprintf("203.0.113.%d", 10+i%8))
		}
		got, _ := signInFindingsFor(t, signInData{users: events}, set)
		wantFindings(t, got, "idp.password_spray HIGH 203.0.113.0/24")
	})
}

func TestSignInThresholdsAreConfigurable(t *testing.T) {
	events := spray(at(20*time.Hour), "203.0.113.9", 95, 19, time.Second)
	set, err := core.IdPSignInLogsConfig{Thresholds: core.IdPSignInThresholds{SprayMinUsers: 10}}.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	got, _ := signInFindingsFor(t, signInData{users: events}, set)
	wantFindings(t, got, "idp.password_spray HIGH 203.0.113.9")
}

func TestSignInAfterSpray(t *testing.T) {
	set := defaultSignInSettings(t)
	attack := spray(at(20*time.Hour), "203.0.113.9", 120, 40, time.Second)
	hit := userEvent(at(20*time.Hour+5*time.Minute), "203.0.113.9", user(7), tool, signInSucceeded)
	stopped := userEvent(at(20*time.Hour+6*time.Minute), "203.0.113.9", user(8), tool, signInAccepted)

	got, facts := signInFindingsFor(t, signInData{users: append(slices.Clone(attack), hit, stopped)}, set)
	wantFindings(t, got,
		"idp.password_spray HIGH 203.0.113.9",
		"idp.sign_in_after_spray CRITICAL "+user(7),
		"idp.sign_in_after_spray HIGH "+user(8))
	// Other targeted users are a count, never a name.
	for _, f := range facts {
		text := fmt.Sprint(f.Data)
		for i := range 40 {
			if i != 7 && i != 8 && strings.Contains(text, user(i)) {
				t.Fatalf("fact names a targeted user without a sign-in: %s", text)
			}
		}
	}
	for _, f := range got {
		if n := len([]rune(f.Title)); n > 72 {
			t.Errorf("title has %d runes: %s", n, f.Title)
		}
		// The optional LLM explainer receives placeholders, not names or addresses.
		out := fmt.Sprintf("%+v", llm.NewRedactor().RedactFinding(f))
		if strings.Contains(out, "@example.com") || strings.Contains(out, "203.0.113.9") {
			t.Errorf("LLM payload holds personal data: %s", out)
		}
	}

	t.Run("99 failures", func(t *testing.T) {
		got, _ := signInFindingsFor(t, signInData{users: append(slices.Clone(attack[:99]), hit)}, set)
		wantFindings(t, got, "idp.password_spray HIGH 203.0.113.9")
	})
	t.Run("sign-in before the attack", func(t *testing.T) {
		early := userEvent(at(19*time.Hour), "203.0.113.9", user(7), browser, signInSucceeded)
		got, _ := signInFindingsFor(t, signInData{users: append(slices.Clone(attack), early, hit)}, set)
		wantFindings(t, got, "idp.password_spray HIGH 203.0.113.9")
	})
	t.Run("sign-in from another network with an ordinary client", func(t *testing.T) {
		other := userEvent(at(21*time.Hour), "198.51.100.7", user(7), browser, signInSucceeded)
		got, _ := signInFindingsFor(t, signInData{users: append(slices.Clone(attack), other)}, set)
		wantFindings(t, got, "idp.password_spray HIGH 203.0.113.9")
	})
}

func TestSignInDistributedSpray(t *testing.T) {
	set := defaultSignInSettings(t)
	rotating := func(n, users int, gap time.Duration) []signInEvent {
		events := spray(at(12*time.Hour), "203.0.113.9", n, users, gap)
		for i := range events {
			events[i].addr, events[i].group = signInSource(fmt.Sprintf("2001:db8:%x::1", i))
		}
		return events
	}
	background := office(at(8*time.Hour), "198.51.100.7", 300, 10)

	t.Run("one attempt per user over hours", func(t *testing.T) {
		got, _ := signInFindingsFor(t, signInData{users: append(rotating(60, 60, 5*time.Minute), background...)}, set)
		wantFindings(t, got, "idp.password_spray MEDIUM 60 addresses")
	})
	t.Run("fast, then a sign-in with the same client", func(t *testing.T) {
		hit := userEvent(at(13*time.Hour), "2001:db8:ffff::1", user(250), tool, signInSucceeded)
		got, _ := signInFindingsFor(t, signInData{users: append(append(rotating(150, 150, time.Second), hit), background...)}, set)
		wantFindings(t, got, "idp.password_spray HIGH 150 addresses", "idp.sign_in_after_spray CRITICAL "+user(250))
	})
	t.Run("client that other people also use", func(t *testing.T) {
		events := append(rotating(150, 150, time.Second), background...)
		// Five people signed in with this client from their own networks before and after the attack.
		for i := range 5 {
			home := fmt.Sprintf("198.51.%d.20", 101+i)
			events = append(events, userEvent(at(9*time.Hour), home, user(300+i), tool, signInSucceeded),
				userEvent(at(15*time.Hour), fmt.Sprintf("192.0.2.%d", i), user(300+i), tool, signInSucceeded))
		}
		got, _ := signInFindingsFor(t, signInData{users: events}, set)
		wantFindings(t, got, "idp.password_spray HIGH 150 addresses")
	})
	t.Run("one ASN with changing clients", func(t *testing.T) {
		events := rotating(60, 60, 5*time.Minute)
		for i := range events {
			events[i].client, events[i].asn = fmt.Sprintf("client-%d", i), 64500
		}
		got, _ := signInFindingsFor(t, signInData{users: append(events, background...)}, set)
		wantFindings(t, got, "idp.password_spray MEDIUM 60 addresses in AS64500")
	})
	t.Run("people at home mistyping during the day", func(t *testing.T) {
		var events []signInEvent
		for i := range 400 {
			addr, when := fmt.Sprintf("2001:db8:%x::1", i), at(time.Duration(i)*2*time.Minute)
			if i%5 == 0 {
				events = append(events, userEvent(when.Add(-15*time.Minute), addr, user(i), browser, signInFailed))
			}
			events = append(events, userEvent(when, addr, user(i), browser, signInSucceeded))
		}
		got, _ := signInFindingsFor(t, signInData{users: events}, set)
		wantFindings(t, got)
	})
	t.Run("legacy mail clients with an old password", func(t *testing.T) {
		var events []signInEvent
		for i := range 60 {
			for m := range 24 * 12 {
				events = append(events, userEvent(at(time.Duration(m)*5*time.Minute+time.Duration(i)*4*time.Second),
					fmt.Sprintf("2001:db8:%x::1", i), user(i), "Office 365 Exchange Online · IMAP4", signInFailed))
			}
		}
		got, _ := signInFindingsFor(t, signInData{users: events}, set)
		wantFindings(t, got)
	})
}

func TestSignInSharedEgressIsNotASpray(t *testing.T) {
	set := defaultSignInSettings(t)
	const nat = "198.51.100.7"

	t.Run("Monday morning", func(t *testing.T) {
		got, _ := signInFindingsFor(t, signInData{users: office(at(8*time.Hour), nat, 900, 3)}, set)
		wantFindings(t, got)
	})
	t.Run("very large egress", func(t *testing.T) {
		got, _ := signInFindingsFor(t, signInData{users: office(at(8*time.Hour), nat, 9000, 4)}, set)
		wantFindings(t, got)
	})
	t.Run("phones with an old password for days", func(t *testing.T) {
		events := office(at(8*time.Hour), nat, 300, 10)
		for i := range 40 {
			for m := range 24 * 6 {
				events = append(events, userEvent(at(time.Duration(m)*10*time.Minute+time.Duration(i)*time.Second), nat, user(i),
					"Office 365 Exchange Online · Exchange ActiveSync", signInFailed))
			}
		}
		got, _ := signInFindingsFor(t, signInData{users: events}, set)
		wantFindings(t, got)
	})
	t.Run("directory outage", func(t *testing.T) {
		var events []signInEvent
		for i := range 600 {
			events = append(events,
				userEvent(at(9*time.Hour+time.Duration(i)*time.Second), nat, user(i), browser, signInFailed),
				userEvent(at(9*time.Hour+time.Duration(i+300)*time.Second), nat, user(i), browser, signInFailed),
				userEvent(at(10*time.Hour+time.Duration(i)*2*time.Second), nat, user(i), browser, signInSucceeded))
		}
		got, _ := signInFindingsFor(t, signInData{users: events}, set)
		wantFindings(t, got)
	})
	t.Run("spray from inside the office", func(t *testing.T) {
		events := office(at(8*time.Hour), nat, 900, 3)
		events = append(events, spray(at(14*time.Hour), nat, 200, 100, time.Second)...)
		events = append(events, userEvent(at(14*time.Hour+10*time.Minute), nat, user(42), tool, signInSucceeded))
		got, _ := signInFindingsFor(t, signInData{users: events}, set)
		wantFindings(t, got, "idp.password_spray HIGH 198.51.100.7", "idp.sign_in_after_spray CRITICAL "+user(42))
	})
}

func TestSignInServicePrincipals(t *testing.T) {
	set := defaultSignInSettings(t)
	steady := func(addr, app string, from, to time.Duration) []signInEvent {
		var out []signInEvent
		for d := from; d < to; d += time.Hour {
			out = append(out, appEvent(at(d), addr, app, signInSucceeded))
		}
		return out
	}
	const ci, bad = "198.51.100.20", "203.0.113.9"
	environments := slices.Concat(steady(ci, "deploy-dev", 0, 24*time.Hour), steady(ci, "deploy-stage", 0, 24*time.Hour),
		steady(ci, "deploy-prod", 0, 24*time.Hour), steady(ci, "backup", 0, 24*time.Hour))

	t.Run("failures, then a sign-in", func(t *testing.T) {
		got, _ := signInFindingsFor(t, signInData{apps: []signInEvent{
			appEvent(at(20*time.Hour), bad, "deploy-prod", signInFailed), appEvent(at(20*time.Hour+time.Minute), bad, "deploy-prod", signInSucceeded),
		}}, set)
		wantFindings(t, got, "idp.service_principal_sign_in_after_failures MEDIUM deploy-prod")
	})
	t.Run("several from one address, some with an invalid secret", func(t *testing.T) {
		events := slices.Concat(environments, []signInEvent{
			appEvent(at(20*time.Hour), bad, "deploy-dev", signInFailed), appEvent(at(20*time.Hour+time.Minute), bad, "deploy-stage", signInFailed),
			appEvent(at(20*time.Hour+2*time.Minute), bad, "deploy-stage", signInSucceeded), appEvent(at(20*time.Hour+3*time.Minute), bad, "deploy-prod", signInSucceeded),
		})
		got, _ := signInFindingsFor(t, signInData{apps: events}, set)
		wantFindings(t, got, "idp.service_principal_sign_in_after_failures HIGH deploy-stage", "idp.service_principals_one_source HIGH 203.0.113.0/24")
	})
	t.Run("valid credentials of three service principals at a new address", func(t *testing.T) {
		events := slices.Concat(environments, steady(bad, "deploy-dev", 20*time.Hour, 21*time.Hour),
			steady(bad, "deploy-stage", 20*time.Hour, 21*time.Hour), steady(bad, "deploy-prod", 20*time.Hour, 21*time.Hour))
		got, _ := signInFindingsFor(t, signInData{apps: events}, set)
		wantFindings(t, got, "idp.service_principals_one_source MEDIUM 203.0.113.0/24")
	})
	t.Run("one service principal per environment behind one address", func(t *testing.T) {
		got, _ := signInFindingsFor(t, signInData{apps: environments}, set)
		wantFindings(t, got)
	})
	t.Run("one of them has an expired secret", func(t *testing.T) {
		events := slices.Clone(environments)
		for d := time.Duration(0); d < 24*time.Hour; d += time.Hour {
			events = append(events, appEvent(at(d), ci, "report-old", signInFailed))
		}
		got, _ := signInFindingsFor(t, signInData{apps: events}, set)
		wantFindings(t, got)
	})
	t.Run("secret expires and is replaced", func(t *testing.T) {
		events := slices.Concat(steady(ci, "deploy-prod", 0, 10*time.Hour), []signInEvent{appEvent(at(10*time.Hour), ci, "deploy-prod", signInFailed)},
			steady(ci, "deploy-prod", 11*time.Hour, 24*time.Hour))
		got, _ := signInFindingsFor(t, signInData{apps: events}, set)
		wantFindings(t, got)
	})
	t.Run("secret expired before the lookback and is replaced", func(t *testing.T) {
		events := slices.Concat([]signInEvent{appEvent(at(time.Hour), ci, "deploy-prod", signInFailed)}, steady(ci, "deploy-prod", 11*time.Hour, 24*time.Hour))
		key := addedKey{at: at(10 * time.Hour), actor: "admin@example.com", actorName: "admin@example.com", targetID: "id-deploy-prod", targetName: "deploy-prod"}
		key.addr, key.group = signInSource("198.51.101.5")
		got, _ := signInFindingsFor(t, signInData{apps: events, keys: []addedKey{key}}, set)
		wantFindings(t, got, "idp.app_credential_added LOW deploy-prod")
	})
	t.Run("hosted runners change address on every run", func(t *testing.T) {
		var events []signInEvent
		for run := range 20 {
			for i, app := range []string{"deploy-dev", "deploy-stage", "deploy-prod"} {
				events = append(events, appEvent(at(time.Duration(run)*time.Hour+time.Duration(i)*time.Minute), fmt.Sprintf("2001:db8:%x::1", run), app, signInSucceeded))
			}
		}
		got, _ := signInFindingsFor(t, signInData{apps: events}, set)
		wantFindings(t, got)
	})
}

func TestSignInAddedCredentials(t *testing.T) {
	set := defaultSignInSettings(t)
	added := func(when time.Time, actor, addr string, app bool) addedKey {
		k := addedKey{at: when, activity: "Add service principal credentials", actor: actor, actorName: actor, actorIsApp: app,
			targetID: "0b6f6a3e-0000-4000-8000-000000000001", targetName: "billing", targetType: "ServicePrincipal", keyTypes: []string{"client secret"}}
		k.addr, k.group = signInSource(addr)
		return k
	}
	attack := append(spray(at(20*time.Hour), "203.0.113.9", 120, 40, time.Second),
		userEvent(at(20*time.Hour+5*time.Minute), "203.0.113.9", user(7), tool, signInSucceeded))
	sprayed := []string{"idp.password_spray HIGH 203.0.113.9", "idp.sign_in_after_spray CRITICAL " + user(7)}

	for name, tc := range map[string]struct {
		users []signInEvent
		key   addedKey
		want  []string
	}{
		"administrator": {nil, added(at(9*time.Hour), "admin@example.com", "198.51.100.7", false), []string{"idp.app_credential_added LOW billing"}},
		"application":   {nil, added(at(9*time.Hour), "7e0f6a3e-0000-4000-8000-000000000002", "", true), []string{"idp.app_credential_added MEDIUM billing"}},
		"account from the attack at another address": {attack, added(at(21*time.Hour), user(7), "192.0.2.4", false), append(slices.Clone(sprayed), "idp.app_credential_added CRITICAL billing")},
		"address of the attack":                      {attack, added(at(21*time.Hour), "admin@example.com", "203.0.113.9", false), append(slices.Clone(sprayed), "idp.app_credential_added CRITICAL billing")},
		"log clock three minutes behind":             {attack, added(at(20*time.Hour+2*time.Minute), user(7), "192.0.2.4", false), append(slices.Clone(sprayed), "idp.app_credential_added CRITICAL billing")},
		"before the attack":                          {attack, added(at(9*time.Hour), user(7), "192.0.2.4", false), append(slices.Clone(sprayed), "idp.app_credential_added LOW billing")},
		"unrelated administrator":                    {attack, added(at(21*time.Hour), "admin@example.com", "198.51.100.7", false), append(slices.Clone(sprayed), "idp.app_credential_added LOW billing")},
	} {
		t.Run(name, func(t *testing.T) {
			got, _ := signInFindingsFor(t, signInData{users: tc.users, keys: []addedKey{tc.key}}, set)
			wantFindings(t, got, tc.want...)
		})
	}
}

// Work stays bounded when an attacker varies every field.
func TestSignInDetectionScales(t *testing.T) {
	const n = 60_000
	events := office(at(0), "198.51.100.7", 200, 10)
	for i := range n {
		e := userEvent(at(time.Duration(i)*1300*time.Millisecond), "198.51.100.7", user(i%20_000), fmt.Sprintf("client-%d", i), signInFailed)
		if i%2 == 0 {
			e.addr, e.group = signInSource(fmt.Sprintf("2001:db8:%x:%x::1", i>>16, i&0xffff))
		}
		events = append(events, e)
	}
	start := time.Now()
	_, facts := signInFindingsFor(t, signInData{users: events}, defaultSignInSettings(t))
	if d := time.Since(start); d > 2*time.Minute { // under a second alone; a quadratic pass takes many minutes
		t.Fatalf("detection took %s", d)
	}
	if len(facts) > 5*maxSignInFactsPerKind {
		t.Fatalf("%d facts", len(facts))
	}
}
