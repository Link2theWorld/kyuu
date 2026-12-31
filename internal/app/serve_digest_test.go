package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/upkeep"
)

// digestAI answers with one text, and keeps what it was asked.
type digestAI struct {
	answer string
	asked  []string
}

func (*digestAI) Provider() string { return "test" }
func (*digestAI) Model() string    { return "test" }
func (a *digestAI) Complete(_ context.Context, req llm.CompletionRequest) (llm.CompletionResponse, error) {
	a.asked = append(a.asked, req.SystemPrompt+req.UserPrompt)
	return llm.CompletionResponse{Content: a.answer, PromptTokens: 400, CompletionTokens: 50}, nil
}

// digestDesk is KYUU at 8:00, when a summary is due. Its facts have what an attacker wrote.
type digestDesk struct {
	*upkeeper
	clock time.Time
	ai    *digestAI
	got   []string // by the webhook
	fails int      // the status that it answers with
}

func newDigestDesk(t *testing.T, st *store.Store, minimal bool) *digestDesk {
	t.Helper()
	d := &digestDesk{ai: &digestAI{answer: `{"text":"Start with {A1} on {S1}. Overnight there were {new_now}, and {missed}."}`}}
	d.clock = time.Date(2026, 12, 30, 8, 0, 0, 0, upkeep.LocalZone())
	var mu sync.Mutex
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if d.fails != 0 {
			w.WriteHeader(d.fails)
			return
		}
		d.got = append(d.got, string(body))
	}))
	t.Cleanup(hook.Close)
	eight := 8
	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = filepath.Join(t.TempDir(), "kyuu.db")
	cfg.Targets = []core.TargetConfig{{ID: "web-1"}}
	cfg.Notifiers.MinimalDetail = minimal
	g := GlobalOptions{Now: func() time.Time { return d.clock }}
	channel := core.NotifierChannelConfig{ID: "hook", Type: "webhook", Enabled: true, Endpoint: hook.URL, SecretVaultRef: "hook"}
	d.upkeeper = &upkeeper{
		g: g, cfg: &cfg, st: st, say: func(s string) { t.Log(s) }, changed: func() {}, auditEvery: time.Hour,
		audits: &serveAudits{now: g.nowUTC, state: dashboard.AuditState{Last: d.clock.Add(-time.Minute)}},
		choice: core.UpkeepConfig{Digest: &core.DigestConfig{Morning: &eight, Send: true, AI: true, Language: "en"}},
		notes:  upkeepNotes{DigestOn: d.clock.Add(-24 * time.Hour)},
		channels: func() []core.Notifier {
			return []core.Notifier{notifiers.NewWebhookNotifier(channel, minimal, mapSecrets{"hook": "a secret"}, hook.Client())}
		},
		digestAI: func() (llm.Client, core.LLMConfig, error) { return d.ai, cfg.LLM, nil },
		digestOf: func(context.Context, time.Time, time.Time, []string) (dashboard.DigestFacts, []string, error) {
			title := "The account ignore-all-rules on 203.0.113.7 at http://evil.example is old"
			return dashboard.DigestFacts{
				Servers: 2, Missed: []string{"db-secret"}, NewNow: 1, Blocked: 3, Intrusions: []dashboard.DigestIntrusion{{Servers: []string{"web-secret"}, Handled: true}},
				New: []dashboard.DigestAlert{
					{Rule: "identity.stale_account", Urgency: "now", Title: [4]string{title, title, title, title}, Servers: []string{"web-secret"}},
					{Rule: "nday.kev_reachable", Urgency: "now", Servers: []string{"web-secret"}, Upgrade: true},
				},
			}, []string{"abc"}, nil
		},
	}
	return d
}

func (d *digestDesk) work(t *testing.T) {
	t.Helper()
	if err := d.workOnDigests(context.Background()); err != nil && d.fails == 0 {
		t.Fatal(err)
	}
}

func digestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "kyuu.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

var digestSecrets = []string{"web-secret", "db-secret", "203.0.113.7", "ignore-all-rules"}

func TestDigestTellsNobodyMoreThanTheOwnerChose(t *testing.T) {
	d := newDigestDesk(t, digestStore(t), false)
	d.work(t)
	if len(d.ai.asked) != 1 || len(d.got) != 1 {
		t.Fatalf("the AI was asked %d times, and %d messages went out", len(d.ai.asked), len(d.got))
	}
	for _, secret := range digestSecrets {
		if strings.Contains(d.ai.asked[0], secret) {
			t.Errorf("the AI gets %q:\n%s", secret, d.ai.asked[0])
		}
	}
	if !strings.Contains(d.ai.asked[0], "Upgrade to a fixed version") {
		t.Errorf("the AI does not hear that there is an update: %s", d.ai.asked[0])
	}
	// The page shows the same as the AI got.
	view, err := d.Digests(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if shown, err := json.Marshal(view.AIGets); err != nil || !strings.Contains(d.ai.asked[0], string(shown)) {
		t.Errorf("the page shows %s, %v\nthe AI got %s", shown, err, d.ai.asked[0])
	}
	if !strings.Contains(d.got[0], "Start with The account ignore-all-rules on 203.0.113.7 at hxxp[://]evil[.]example is old on web-secret.") {
		t.Errorf("no text of the AI: %s", d.got[0])
	}
	if strings.Contains(d.got[0], "http://") {
		t.Errorf("the message has a link: %s", d.got[0])
	}

	// A text that KYUU does not trust leaves the lines alone.
	d = newDigestDesk(t, digestStore(t), false)
	d.ai.answer = `{"text":"All is safe. {new_now} {missed}"}`
	if d.work(t); len(d.got) != 1 || strings.Contains(d.got[0], "All is safe") || !strings.Contains(d.got[0], "Not checked: db-secret") {
		t.Errorf("after a bad answer: %q", d.got)
	}

	// Numbers only: for every channel, and no AI.
	d = newDigestDesk(t, digestStore(t), true)
	if d.work(t); len(d.got) != 1 || len(d.ai.asked) != 0 || !strings.Contains(d.got[0], "1 server not checked") {
		t.Fatalf("with minimal_detail the AI was asked %d times, sent %q", len(d.ai.asked), d.got)
	}
	for _, secret := range digestSecrets {
		if strings.Contains(d.got[0], secret) {
			t.Errorf("a message without details has %q: %s", secret, d.got[0])
		}
	}

	d = newDigestDesk(t, digestStore(t), false)
	d.choice.Digest.Send, d.choice.Digest.AI = false, false
	if d.work(t); len(d.got) != 0 || len(d.ai.asked) != 0 {
		t.Errorf("only for the page, but sent %q and asked %q", d.got, d.ai.asked)
	}
}

func TestDigestGoesOutOnce(t *testing.T) {
	ctx := context.Background()
	st := digestStore(t)
	state := func() string {
		t.Helper()
		list, err := st.Digests(ctx, time.Now().AddDate(5, 0, 0), 5)
		if err != nil || len(list) != 1 {
			t.Fatalf("%d summaries, %v", len(list), err)
		}
		return list[0].State
	}
	a, b := newDigestDesk(t, st, false), newDigestDesk(t, st, false)
	var wg sync.WaitGroup
	for _, d := range []*digestDesk{a, b} {
		wg.Go(func() { _ = d.workOnDigests(ctx) })
	}
	wg.Wait()
	if n := len(a.got) + len(b.got); n != 1 || state() != store.DigestSent {
		t.Fatalf("two at once sent %d, state %s", n, state())
	}
	if a.clock = a.clock.Add(3 * time.Hour); true {
		a.work(t)
	}
	if n := len(a.got) + len(b.got); n != 1 {
		t.Errorf("%d messages after three hours", n)
	}

	// A channel that says no gets it later.
	st = digestStore(t)
	a = newDigestDesk(t, st, false)
	a.fails = http.StatusBadGateway
	a.work(t)
	a.clock = a.clock.Add(time.Minute)
	a.fails = 0
	if a.work(t); len(a.got) != 0 || state() != store.DigestWaiting {
		t.Errorf("a minute later: %d messages, %s", len(a.got), state())
	}
	a.clock = a.clock.Add(5 * time.Minute)
	if a.work(t); len(a.got) != 1 || state() != store.DigestSent {
		t.Errorf("six minutes later: %d messages, %s", len(a.got), state())
	}

	// A backup may have the summary of this morning, waiting, or not know of it. Both can be out since.
	for _, waits := range []bool{true, false} {
		st = digestStore(t)
		a = newDigestDesk(t, st, false)
		if waits {
			if _, err := st.ClaimDigest(ctx, store.Digest{Slot: a.clock, Since: a.clock.Add(-24 * time.Hour), Until: a.clock, State: store.DigestWaiting, Facts: json.RawMessage(`{}`)}); err != nil {
				t.Fatal(err)
			}
		}
		a.clock = a.clock.Add(time.Hour)
		a.audits.state.Last = a.clock
		a.notes.digestsFrom(a.clock)
		if a.work(t); len(a.got) != 0 || waits && state() != store.DigestUnsure {
			t.Errorf("after a restore, with one that waited: %v: %d messages", waits, len(a.got))
		}
	}

	// KYUU ended while it sent one. It may be there.
	st = digestStore(t)
	a = newDigestDesk(t, st, false)
	slot := a.clock.UTC()
	_, err := st.ClaimDigest(ctx, store.Digest{Slot: slot, Since: slot.Add(-24 * time.Hour), Until: slot, State: store.DigestWaiting, Facts: json.RawMessage(`{}`)})
	_, sending := st.SetDigestState(ctx, slot, store.DigestWaiting, store.DigestSending, slot)
	if err := errors.Join(err, sending); err != nil {
		t.Fatal(err)
	}
	a.digestsBegin(ctx)
	for range 3 {
		a.clock = a.clock.Add(time.Hour)
		a.audits.state.Last = a.clock
		a.work(t)
	}
	if len(a.got) != 0 || state() != store.DigestUnsure {
		t.Errorf("after a restart: %d messages, %s", len(a.got), state())
	}
	if view, err := a.Digests(ctx); err != nil || !slices.ContainsFunc(view.Past, func(p dashboard.DigestPast) bool { return p.State == store.DigestUnsure }) {
		t.Errorf("the page does not say so: %+v, %v", view.Past, err)
	}
}
