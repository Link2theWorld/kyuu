package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/security"
)

type zoneRule map[string]any

type zoneSet struct {
	id    string
	rules []zoneRule
}

// testZone answers the Rulesets API calls that the official documentation lists, and "Could not route" to all others.
type testZone struct {
	mu     sync.Mutex
	sets   map[string]*zoneSet // by phase
	nextID int
	writes []string
	// lose drops the answer to the next write after the zone made the change.
	lose bool
	// refuse answers every call with this status.
	refuse int
	ledger *security.Ledger
	// gate opens a gate to the zone that tracks nothing yet, like a process that has just started.
	gate func() *WAFApprovalGate
}

func newTestZone(t *testing.T, rules ...zoneRule) (*testZone, *WAFApprovalGate) {
	t.Helper()
	z := &testZone{sets: map[string]*zoneSet{}}
	if len(rules) > 0 {
		z.replace(WAFPhaseCustom, rules)
	}
	srv := httptest.NewServer(z)
	t.Cleanup(srv.Close)
	vault, ledger := openTestVaultAndLedger(t)
	if err := vault.Set("waf_tok", "fake-waf-token-000000000000"); err != nil {
		t.Fatal(err)
	}
	z.ledger = ledger
	z.gate = func() *WAFApprovalGate {
		gate, err := NewWAFApprovalGate(WAFApprovalConfig{
			Enabled: true, BaseURL: srv.URL, ZoneID: "z1", WAFTokenVaultRef: "waf_tok", AllowedApprovers: []string{"alice", AutoDefenseApproverID},
		}, vault, z.ledger)
		if err != nil {
			t.Fatal(err)
		}
		return gate
	}
	return z, z.gate()
}

func (z *testZone) id(prefix string) string {
	z.nextID++
	return fmt.Sprintf("%s_%d", prefix, z.nextID)
}

// replace is what a PUT on the entry point does: the rules it does not name are gone, those without an ID get one.
func (z *testZone) replace(phase string, rules []zoneRule) *zoneSet {
	set := z.sets[phase]
	if set == nil {
		set = &zoneSet{id: z.id("set")}
		z.sets[phase] = set
	}
	set.rules = nil
	for _, r := range rules {
		r = maps.Clone(r)
		if r["id"] == nil {
			r["id"] = z.id("rule")
		}
		set.rules = append(set.rules, r)
	}
	return set
}

// renumber sends the whole list back without IDs, as Terraform does.
func (z *testZone) renumber(phase string) {
	set := z.sets[phase]
	if set == nil {
		return
	}
	for _, r := range set.rules {
		delete(r, "id")
	}
	z.replace(phase, set.rules)
}

// foreign lists the rules that are not from KYUU, without their IDs.
func (z *testZone) foreign(phase string) []zoneRule {
	z.mu.Lock()
	defer z.mu.Unlock()
	return z.pick(phase, false)
}

func (z *testZone) ours(phase string) []zoneRule {
	z.mu.Lock()
	defer z.mu.Unlock()
	return z.pick(phase, true)
}

func (z *testZone) pick(phase string, kyuu bool) []zoneRule {
	set := z.sets[phase]
	if set == nil {
		return nil
	}
	var out []zoneRule
	for _, r := range set.rules {
		desc, _ := r["description"].(string)
		if managed, _, _ := ParseKYUUWAFDescription(desc); managed == kyuu {
			r = maps.Clone(r)
			if !kyuu {
				delete(r, "id")
			}
			out = append(out, r)
		}
	}
	return out
}

func (z *testZone) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	z.mu.Lock()
	defer z.mu.Unlock()
	fail := func(status, code int, message string) {
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, `{"result":null,"success":false,"errors":[{"code":%d,"message":%q}],"messages":[]}`, code, message)
	}
	if z.refuse != 0 {
		fail(z.refuse, 10000, "refused")
		return
	}
	var body json.RawMessage
	_ = json.NewDecoder(r.Body).Decode(&body)
	answer := func(phase string, set *zoneSet) {
		if r.Method != http.MethodGet {
			z.writes = append(z.writes, r.Method+" "+r.URL.Path)
			if z.lose {
				z.lose = false
				panic(http.ErrAbortHandler)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"id": set.id, "phase": phase, "rules": set.rules}})
	}

	path, ok := strings.CutPrefix(r.URL.Path, "/zones/z1/rulesets")
	if !ok {
		fail(http.StatusNotFound, 7003, "Could not route")
		return
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 3 && parts[0] == "phases" && parts[2] == "entrypoint" {
		phase := parts[1]
		switch r.Method {
		case http.MethodGet:
			if set := z.sets[phase]; set != nil {
				answer(phase, set)
			} else {
				fail(http.StatusNotFound, 10003, "could not find entrypoint ruleset in the "+phase+" phase")
			}
		case http.MethodPut:
			var in struct{ Rules []zoneRule }
			_ = json.Unmarshal(body, &in)
			answer(phase, z.replace(phase, in.Rules))
		default:
			fail(http.StatusMethodNotAllowed, 10405, "Method not allowed")
		}
		return
	}
	if parts[0] == "" && r.Method == http.MethodPost {
		var in struct {
			Name, Kind, Phase string
			Rules             []zoneRule
		}
		_ = json.Unmarshal(body, &in)
		if in.Name == "" || in.Kind != "zone" || z.sets[in.Phase] != nil {
			fail(http.StatusBadRequest, 20217, "invalid ruleset, or the phase has one")
			return
		}
		answer(in.Phase, z.replace(in.Phase, in.Rules))
		return
	}
	for phase, set := range z.sets {
		if parts[0] != set.id || len(parts) < 2 || parts[1] != "rules" {
			continue
		}
		var rule zoneRule
		_ = json.Unmarshal(body, &rule)
		if len(parts) == 2 && r.Method == http.MethodPost {
			rule["id"] = z.id("rule")
			set.rules = append(set.rules, rule)
			answer(phase, set)
			return
		}
		i := slices.IndexFunc(set.rules, func(r zoneRule) bool { return r["id"] == parts[len(parts)-1] })
		if len(parts) != 3 || i < 0 {
			break
		}
		switch r.Method {
		case http.MethodPatch:
			rule["id"] = set.rules[i]["id"]
			set.rules[i] = rule
		case http.MethodDelete:
			set.rules = slices.Delete(set.rules, i, i+1)
		}
		answer(phase, set)
		return
	}
	fail(http.StatusNotFound, 7003, "Could not route")
}

func sameRules(a, b []zoneRule) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

var zoneNow = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

func usersRules() []zoneRule {
	return []zoneRule{
		{"action": "block", "expression": `(ip.geoip.country eq "XX")`, "description": "block a country", "enabled": true},
		{"action": "skip", "expression": "(ip.src eq 203.0.113.9)", "description": "allow my office", "enabled": true},
		{"action": "managed_challenge", "expression": `(http.request.uri.path contains "/wp-login")`, "description": "protect the login", "enabled": false},
	}
}

func blockAt(gate *WAFApprovalGate, id, ip string, now time.Time, ttl time.Duration) (WAFAppliedRule, error) {
	return gate.ApproveAndExecute(context.Background(),
		WAFMitigationRequest{RequestID: id, SourceIP: ip, Action: WAFActionBlock, RequestedAt: now, ExpiresAt: now.Add(ttl)},
		HumanApproval{RequestID: id, ApproverID: "alice", ApprovedAt: now})
}

func limitAt(gate *WAFApprovalGate, id string, now time.Time, ttl time.Duration) (WAFAppliedRule, error) {
	return gate.UpsertCustomRule(context.Background(), WAFRuleSpec{
		Action:    WAFActionRateLimit,
		Predicate: WAFRulePredicate{PathPrefixes: []string{"/v1/models"}},
		RateLimit: &WAFRateLimitSpec{RequestsPerPeriod: 20, PeriodSeconds: 60},
		TTL:       ttl,
		Reason:    "scan of the API",
	}, WAFRuleGuard{}, HumanApproval{RequestID: id, ApproverID: "alice", ApprovedAt: now})
}

func TestRulesOfTheZoneSurviveABlock(t *testing.T) {
	z, gate := newTestZone(t, usersRules()...)
	before := z.foreign(WAFPhaseCustom)
	first, err := blockAt(gate, "wafreq_1", "198.51.100.10", zoneNow, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := blockAt(gate, "wafreq_2", "198.51.100.11", zoneNow, time.Hour); err != nil {
		t.Fatal(err)
	}
	if got := z.foreign(WAFPhaseCustom); !sameRules(got, before) {
		t.Fatalf("rules of the user after two blocks: %v", got)
	}
	if got := z.ours(WAFPhaseCustom); len(got) != 2 || got[0]["id"] != first.RuleID {
		t.Fatalf("rules of KYUU: %v, the first was recorded as %s", got, first.RuleID)
	}
	if err := gate.Revoke(context.Background(), first, "alice"); err != nil {
		t.Fatal(err)
	}
	if got := z.ours(WAFPhaseCustom); len(got) != 1 || !strings.Contains(got[0]["expression"].(string), "198.51.100.11") {
		t.Fatalf("rules of KYUU after the first was revoked: %v", got)
	}
	if got := z.foreign(WAFPhaseCustom); !sameRules(got, before) {
		t.Fatalf("rules of the user after the revocation: %v", got)
	}
}

func TestFirstRuleOfAPhaseCreatesItsRuleset(t *testing.T) {
	z, gate := newTestZone(t)
	if _, err := blockAt(gate, "wafreq_1", "198.51.100.10", zoneNow, time.Hour); err != nil {
		t.Fatal(err)
	}
	rate, err := limitAt(gate, "wafreq_2", zoneNow, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got := z.ours(WAFPhaseRateLimit); len(got) != 1 || got[0]["id"] != rate.RuleID {
		t.Fatalf("rate limits: %v, recorded as %s", got, rate.RuleID)
	}
	for _, w := range z.writes {
		if strings.HasPrefix(w, http.MethodPut) {
			t.Fatalf("a PUT replaces all rules: %v", z.writes)
		}
	}
}

func TestNothingIsWrittenWhenTheRulesCannotBeRead(t *testing.T) {
	z, gate := newTestZone(t, usersRules()...)
	for _, status := range []int{http.StatusForbidden, http.StatusTooManyRequests, http.StatusBadGateway} {
		z.refuse = status
		if _, err := blockAt(gate, fmt.Sprintf("wafreq_%d", status), "198.51.100.10", zoneNow, time.Hour); err == nil {
			t.Errorf("HTTP %d: the block was reported as applied", status)
		}
	}
	if len(z.writes) > 0 {
		t.Fatalf("writes: %v", z.writes)
	}
}

func TestLostAnswerDoesNotLoseTheRule(t *testing.T) {
	z, gate := newTestZone(t, usersRules()...)
	z.lose = true
	applied, err := blockAt(gate, "wafreq_1", "198.51.100.10", zoneNow, time.Hour)
	if err != nil {
		t.Fatalf("the rule is in the zone: %v", err)
	}
	if got := z.ours(WAFPhaseCustom); len(got) != 1 || got[0]["id"] != applied.RuleID {
		t.Fatalf("rules of KYUU: %v, recorded as %s", got, applied.RuleID)
	}
}

func TestRevokeFindsARuleWithANewID(t *testing.T) {
	z, gate := newTestZone(t, usersRules()...)
	applied, err := blockAt(gate, "wafreq_1", "198.51.100.10", zoneNow, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	z.renumber(WAFPhaseCustom)
	if err := gate.Revoke(context.Background(), applied, "alice"); err != nil {
		t.Fatal(err)
	}
	if got := z.ours(WAFPhaseCustom); len(got) != 0 {
		t.Fatalf("still in the zone: %v", got)
	}
	if err := gate.Revoke(context.Background(), applied, "alice"); err != nil {
		t.Fatalf("a rule that is gone counts as revoked: %v", err)
	}
}

func TestForgottenRuleEndsAtItsExpiry(t *testing.T) {
	z, gate := newTestZone(t, append(usersRules(),
		// Earlier versions could change a rule of the user. Without its record nobody knows what it was.
		zoneRule{"action": "block", "expression": "(ip.src eq 203.0.113.80)", "description": "KYUU auto-defense req=enf_1 expires=2026-12-20T00:00:00Z"})...)
	if _, err := blockAt(gate, "wafreq_1", "198.51.100.10", zoneNow, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := limitAt(gate, "wafreq_2", zoneNow, time.Hour); err != nil {
		t.Fatal(err)
	}
	gate = z.gate() // the record is lost
	for _, step := range []struct {
		after time.Duration
		left  int
	}{{0, 2}, {time.Hour, 2}, {time.Hour + forgottenAfter, 0}} {
		if _, err := gate.RemoveForgotten(context.Background(), zoneNow.Add(step.after)); err != nil {
			t.Fatal(err)
		}
		if got := len(z.ours(WAFPhaseCustom)) - 1 + len(z.ours(WAFPhaseRateLimit)); got != step.left {
			t.Fatalf("%v after the block: %d rules left, want %d", step.after, got, step.left)
		}
	}
	if got := z.foreign(WAFPhaseCustom); !sameRules(got, usersRules()) {
		t.Fatalf("rules of the user: %v", got)
	}
}

func TestNobodyChangesARuleOfTheUser(t *testing.T) {
	ctx := context.Background()
	// Earlier versions did after an approval, and put no mark on the rule.
	const changed = "KYUU auto-defense req=enf_1 expires=2026-12-24T13:00:00Z"
	theirs := zoneRule{"action": "skip", "expression": "(ip.src eq 203.0.113.9)", "description": "allow my office", "enabled": true}
	for _, description := range []string{theirs["description"].(string), changed} {
		rule := maps.Clone(theirs)
		rule["description"] = description
		z, gate := newTestZone(t, rule)
		id := z.sets[WAFPhaseCustom].rules[0]["id"].(string)
		for _, approver := range []string{AutoDefenseApproverID, "alice"} {
			_, err := gate.UpsertCustomRule(ctx, WAFRuleSpec{
				RuleID: id, Action: WAFActionBlock, TTL: time.Hour, Predicate: WAFRulePredicate{PathPrefixes: []string{"/wp-login"}},
			}, WAFRuleGuard{}, HumanApproval{ApproverID: approver, ApprovedAt: zoneNow})
			if !errors.Is(err, ErrWAFRuleNotOwned) || len(z.writes) > 0 {
				t.Errorf("%q changed by %s: %v %v", description, approver, err, z.writes)
			}
		}
		if description != changed {
			continue
		}
		gate.TrackAppliedRules([]WAFAppliedRule{{
			RequestID: "enf_1", RulesetID: z.sets[WAFPhaseCustom].id, RuleID: id, ExpiresAt: zoneNow.Add(time.Hour), WasUpdated: true,
			PreviousExpression: theirs["expression"].(string), PreviousAction: "skip", PreviousDescription: theirs["description"].(string),
		}})
		if _, err := gate.RemoveForgotten(ctx, zoneNow.Add(48*time.Hour)); err != nil {
			t.Fatal(err)
		}
		if _, err := gate.RevokeExpired(ctx, zoneNow.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if got := z.foreign(WAFPhaseCustom); !sameRules(got, []zoneRule{theirs}) {
			t.Fatalf("after the expiry: %v", z.sets[WAFPhaseCustom].rules)
		}
	}
}

// A broken audit ledger, or one that cannot be written, does not keep a rule in the zone.
func TestRuleEndsWithoutTheLedger(t *testing.T) {
	ctx := context.Background()
	for name, spoil := range map[string]func(path string) error{
		"broken":       func(path string) error { return os.WriteFile(path, []byte("{}\n"), 0o600) },
		"not writable": func(path string) error { return errors.Join(os.Rename(path, path+".old"), os.Mkdir(path, 0o700)) },
	} {
		for how, end := range map[string]func(*testZone, *WAFApprovalGate, WAFAppliedRule) ([]string, error){
			"revoked": func(_ *testZone, gate *WAFApprovalGate, rule WAFAppliedRule) ([]string, error) {
				return []string{rule.RuleID}, gate.Revoke(ctx, rule, "alice")
			},
			"expired": func(_ *testZone, gate *WAFApprovalGate, _ WAFAppliedRule) ([]string, error) {
				return gate.RevokeExpired(ctx, zoneNow.Add(time.Hour))
			},
			"forgotten": func(z *testZone, _ *WAFApprovalGate, _ WAFAppliedRule) ([]string, error) {
				return z.gate().RemoveForgotten(ctx, zoneNow.Add(2*time.Hour))
			},
		} {
			t.Run(name+"/"+how, func(t *testing.T) {
				z, _ := newTestZone(t)
				path := filepath.Join(t.TempDir(), "ledger.jsonl")
				var err error
				if z.ledger, err = security.OpenLedger(path); err != nil {
					t.Fatal(err)
				}
				gate := z.gate()
				rule, err := blockAt(gate, "wafreq_1", "198.51.100.10", zoneNow, time.Hour)
				if err != nil {
					t.Fatal(err)
				}
				if err := spoil(path); err != nil {
					t.Fatal(err)
				}
				ids, err := end(z, gate, rule)
				if left := z.ours(WAFPhaseCustom); len(left) != 0 || !slices.Equal(ids, []string{rule.RuleID}) {
					t.Errorf("reported %v, in the zone %v", ids, left)
				}
				if unrecorded := name == "not writable"; errors.Is(err, ErrRemovalUnrecorded) != unrecorded || (err != nil) != unrecorded {
					t.Errorf("error: %v", err)
				}
			})
		}
	}
}

func TestRuleThatTheUserTookOverStays(t *testing.T) {
	z, gate := newTestZone(t)
	if _, err := blockAt(gate, "wafreq_1", "198.51.100.10", zoneNow, time.Hour); err != nil {
		t.Fatal(err)
	}
	z.sets[WAFPhaseCustom].rules[0]["description"] = "keep blocking this one"
	if _, err := gate.RevokeExpired(context.Background(), zoneNow.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if len(z.foreign(WAFPhaseCustom)) != 1 {
		t.Fatal("deleted a rule that the user had renamed")
	}
}

// Whatever happens in whatever order, the rules of the user stay as they are and no rule of KYUU outlives its expiry.
// KYUU_TEST_SEEDS sets the number of orders.
func TestZoneInRandomOrder(t *testing.T) {
	seeds := uint64(20)
	if n, err := strconv.ParseUint(os.Getenv("KYUU_TEST_SEEDS"), 10, 32); err == nil {
		seeds = n
	}
	z, _ := newTestZone(t)
	ctx, dir := context.Background(), t.TempDir()
	for seed := range seeds {
		ledger, err := security.OpenLedger(filepath.Join(dir, fmt.Sprintf("ledger-%d.jsonl", seed)))
		if err != nil {
			t.Fatal(err)
		}
		z.ledger = ledger
		rnd := rand.New(rand.NewPCG(seed, 0))
		var log []string
		fatal := func(format string, args ...any) {
			t.Helper()
			t.Fatalf("seed %d after %s: %s", seed, strings.Join(log, ", "), fmt.Sprintf(format, args...))
		}
		users := usersRules()
		z.sets, z.refuse, z.lose = map[string]*zoneSet{}, 0, false
		z.replace(WAFPhaseCustom, users)
		gate, now := z.gate(), zoneNow
		var saved []WAFAppliedRule // the records on disk
		for range 60 {
			step := rnd.IntN(11)
			log = append(log, fmt.Sprint(step))
			switch step {
			case 0, 1, 2:
				z.lose = rnd.IntN(3) == 0
				id, ttl := fmt.Sprintf("wafreq_%d_%d", seed, len(log)), time.Duration(10+rnd.IntN(120))*time.Minute
				var applied WAFAppliedRule
				var err error
				if step == 2 {
					applied, err = limitAt(gate, id, now, ttl)
				} else {
					applied, err = blockAt(gate, id, fmt.Sprintf("198.51.100.%d", 1+rnd.IntN(250)), now, ttl)
				}
				if err == nil {
					saved = append(saved, applied)
				} else if z.refuse == 0 {
					fatal("block: %v", err)
				}
				z.lose = false
			case 3:
				if len(saved) == 0 {
					continue
				}
				i := rnd.IntN(len(saved))
				if err := gate.Revoke(ctx, saved[i], "alice"); err == nil {
					saved = slices.Delete(saved, i, i+1)
				} else if z.refuse == 0 {
					fatal("revoke: %v", err)
				}
			case 4, 5:
				now = now.Add(time.Duration(rnd.IntN(60)) * time.Minute)
				_, err := gate.RevokeExpired(ctx, now)
				_, forgottenErr := gate.RemoveForgotten(ctx, now)
				if err = errors.Join(err, forgottenErr); z.refuse != 0 {
					break
				}
				if err != nil {
					fatal("expiry: %v", err)
				}
				saved = slices.DeleteFunc(saved, func(r WAFAppliedRule) bool { return !now.Before(r.ExpiresAt) })
				for _, r := range append(z.ours(WAFPhaseCustom), z.ours(WAFPhaseRateLimit)...) {
					if _, _, expires := ParseKYUUWAFDescription(r["description"].(string)); !now.Before(expires.Add(forgottenAfter)) {
						fatal("still there: %v", r)
					}
				}
			case 6:
				z.renumber(WAFPhaseCustom)
				z.renumber(WAFPhaseRateLimit)
			case 7:
				users = append(users, zoneRule{"action": "log", "expression": fmt.Sprintf("(http.host eq %q)", fmt.Sprint(len(log), ".example.com"))})
				set := z.sets[WAFPhaseCustom]
				z.replace(WAFPhaseCustom, append(set.rules, users[len(users)-1]))
			case 8: // the user deletes the last rule of KYUU by hand
				if set := z.sets[WAFPhaseCustom]; len(z.ours(WAFPhaseCustom)) > 0 {
					i := len(set.rules) - 1
					for ; !strings.HasPrefix(fmt.Sprint(set.rules[i]["description"]), "KYUU "); i-- {
					}
					set.rules = slices.Delete(set.rules, i, i+1)
				}
			case 9: // a restart, sometimes before the last record was written
				if len(saved) > 0 && rnd.IntN(3) == 0 {
					saved = saved[:len(saved)-1]
				}
				gate = z.gate()
				gate.TrackAppliedRules(saved)
			case 10:
				z.refuse = []int{0, 0, http.StatusBadGateway, http.StatusForbidden}[rnd.IntN(4)]
			}
			if got := z.foreign(WAFPhaseCustom); !sameRules(got, users) {
				fatal("rules of the user: %v", got)
			}
		}
		z.refuse, now = 0, now.Add(24*time.Hour)
		_, err = gate.RevokeExpired(ctx, now)
		_, forgottenErr := gate.RemoveForgotten(ctx, now)
		if err = errors.Join(err, forgottenErr); err != nil {
			fatal("last expiry: %v", err)
		}
		if left := append(z.ours(WAFPhaseCustom), z.ours(WAFPhaseRateLimit)...); len(left) > 0 {
			fatal("left behind: %v", left)
		}
	}
}
