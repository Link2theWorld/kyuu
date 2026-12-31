package traps

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

const testInferenceURL = "https://ai.example.com"

func TestInferenceBaseURL_InDecoys(t *testing.T) {
	plan := func(d DecoyDefaults) (map[string]map[string]string, string) {
		params, err := d.SpecParams()
		if err != nil {
			t.Fatal(err)
		}
		bundle, err := PlanBundle(context.Background(), PlanOptions{
			Specs:         []core.TrapSpec{{PluginID: PluginIDFakeEnv, Host: "host-01", Location: "/srv/app/.env.bak", CallbackURL: "https://canary.example.com"}},
			DefaultParams: params,
		})
		if err != nil {
			t.Fatal(err)
		}
		return params, bundle.Files[0].Content
	}
	_, before := plan(DecoyDefaults{})
	if strings.Contains(before, "OPENAI") {
		t.Fatalf("default decoy has an OpenAI key:\n%s", before)
	}
	_, content := plan(DecoyDefaults{InferenceBaseURL: testInferenceURL})
	if got := envValue(t, content, "\n", "OPENAI_BASE_URL"); got != testInferenceURL+"/v1" {
		t.Errorf("OPENAI_BASE_URL = %q", got)
	}
	if !strings.Contains(content, "INTERNAL_VAULT_API_KEY=") || !strings.Contains(content, "https://canary.example.com") {
		t.Errorf("the HTTP value lost its callback URL:\n%s", content)
	}
	// Explicit kinds stay as configured.
	params, content := plan(DecoyDefaults{InferenceBaseURL: testInferenceURL, ValueKinds: []string{ValueKindHTTP}})
	if strings.Contains(content, "OPENAI") {
		t.Errorf("explicit value kinds were extended: %v", params)
	}
}

func TestInferenceKeys_MatchAndRecord(t *testing.T) {
	ctx := context.Background()
	f := newPerSourceFixtureWith(t, DecoyDefaults{PerSourceValues: true})
	f.rec.cfg.InferenceBaseURL = testInferenceURL
	bundle, err := PlanBundle(ctx, PlanOptions{
		Store: f.st,
		Specs: []core.TrapSpec{{PluginID: PluginIDFakeEnv, Host: "host-01", Location: "/srv/app/.env.bak", CallbackURL: f.srv.URL,
			Params: map[string]string{paramValueKinds: "http,openai,llm_gateway"}}},
		Now: f.clock.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
	internalTrap, content := bundle.Traps[0], bundle.Files[0].Content
	internalKey := envValue(t, content, "\n", "OPENAI_API_KEY")
	httpKey := envValue(t, content, "\n", "INTERNAL_VAULT_API_KEY")

	_, body := f.read("/.env", "203.0.113.7", f.routeKey)
	readerKey := envValue(t, body, "\n", "OPENAI_API_KEY")
	if got := envValue(t, body, "\n", "OPENAI_BASE_URL"); got != testInferenceURL+"/v1" {
		t.Errorf("per-source base URL = %q", got)
	}

	for name, tc := range map[string]struct {
		key                  string
		answerable, external bool
		trapID               string
	}{
		"internal key":     {internalKey, true, false, internalTrap.ID},
		"per-source key":   {readerKey, true, true, f.trap.ID},
		"HTTP decoy value": {httpKey, false, false, internalTrap.ID},
		"unknown key":      {"sk-proj-0000000000000000000000000000", false, false, ""},
		"empty":            {"", false, false, ""},
	} {
		m := f.rec.MatchInferenceKey(ctx, tc.key)
		if m.Answerable() != tc.answerable || m.External() != tc.external || (m != nil && m.Trap.ID != tc.trapID) || (m == nil) != (tc.trapID == "") {
			t.Errorf("%s: match = %+v", name, m)
		}
	}

	use := func(key, stage, agent string, headers http.Header) {
		f.rec.RecordInferenceUse(ctx, InferenceUse{Match: f.rec.MatchInferenceKey(ctx, key), Stage: stage, SourceIP: "192.0.2.44", SourceVerified: true,
			UserAgent: agent, Headers: headers, RoutePath: "/v1/chat/completions", Summary: "openai POST /v1/chat/completions"})
	}
	use(internalKey, core.InferenceStageUsed, "python-httpx/0.27", nil)
	if n := len(f.notif.list()); n != 1 {
		t.Fatalf("%d intrusion alerts for an internal key", n)
	}
	use(readerKey, core.InferenceStageUsed, "python-httpx/0.27", nil)
	// A client cannot set the KYUU header.
	use("", core.InferenceStageProbe, "zgrab/0.x", http.Header{"Kyuu.inference": {"used"}, "KYUU.INFERENCE": {"used"}})
	if n := len(f.notif.list()); n != 1 {
		t.Errorf("%d alerts after external events, want 1", n)
	}
	uses := f.events(core.TrapEventExternalValueUsed)
	if len(uses) != 1 || uses[0].Headers[core.InferenceEventHeader] != core.InferenceStageUsed || uses[0].Headers[intelReadNetwork] != "203.0.113.0/24" {
		t.Errorf("per-source use = %+v", uses)
	}
	recon, err := f.st.ListTrapEvents(ctx, store.TrapEventFilter{Kind: core.TrapEventRecon})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range recon {
		if ev.UserAgent == "zgrab/0.x" {
			found = true
			if ev.Headers[core.InferenceEventHeader] != core.InferenceStageProbe || ev.Tier != core.TrapTierExternal || ev.TrapID != "" {
				t.Errorf("recon event = %+v", ev)
			}
		}
	}
	if !found {
		t.Error("no recon event for a request without a key")
	}

	// The export holds hashes and trap IDs, and works on a receiver that has no store of its traps.
	keys, err := f.rec.ExportInferenceKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(keys)
	for _, secret := range []string{internalKey, readerKey, "host-01", "/srv/app", "203.0.113", internalTrap.TokenID} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("the key file holds %q", secret)
		}
	}
	notif := &captureNotifier{}
	remote, err := NewReceiver(ReceiverConfig{Store: openTestStore(t), Notifiers: []core.Notifier{notif}, Now: f.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	notif.wait = remote.Wait
	if err := remote.SetInferenceKeys(keys); err != nil {
		t.Fatal(err)
	}
	if m := remote.MatchInferenceKey(ctx, internalKey); !m.Answerable() || m.External() || m.Trap.ID != internalTrap.ID {
		t.Errorf("imported internal key = %+v", m)
	}
	m := remote.MatchInferenceKey(ctx, readerKey)
	if !m.Answerable() || !m.External() || m.Trap.ID != f.trap.ID {
		t.Errorf("imported per-source key = %+v", m)
	}
	remote.RecordInferenceUse(ctx, InferenceUse{Match: m, Stage: core.InferenceStageUsed, SourceIP: "192.0.2.44"})
	if len(notif.list()) != 0 {
		t.Error("an imported per-source key raised an intrusion")
	}
	remote.RecordInferenceUse(ctx, InferenceUse{Match: remote.MatchInferenceKey(ctx, internalKey), Stage: core.InferenceStageProbe, SourceIP: "192.0.2.44"})
	if len(notif.list()) != 1 {
		t.Error("an imported internal key raised no intrusion")
	}
	if remote.MatchInferenceKey(ctx, httpKey) != nil {
		t.Error("the HTTP decoy value was exported")
	}
	for name, bad := range map[string][]InferenceKey{
		"empty": nil,
		"hash":  {{SHA256: "abc", Kind: ValueKindOpenAI, Tier: core.TrapTierInternal, TrapID: "t"}},
		"kind":  {{SHA256: keys[0].SHA256, Kind: ValueKindPostgres, Tier: core.TrapTierInternal, TrapID: "t"}},
		"tier":  {{SHA256: keys[0].SHA256, Kind: ValueKindOpenAI, Tier: "x", TrapID: "t"}},
		"trap":  {{SHA256: keys[0].SHA256, Kind: ValueKindOpenAI, Tier: core.TrapTierInternal}},
	} {
		if err := remote.SetInferenceKeys(bad); err == nil {
			t.Errorf("%s key list accepted", name)
		}
	}
}

// The callback URL answers an API call with an issued key only when a handler is attached; every other
// request gets the answer it got before.
func TestServeInference_OnlyIssuedKeysReachTheHandler(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	notif := &captureNotifier{}
	clock := &testClock{now: time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)}
	rec, err := NewReceiver(ReceiverConfig{Store: st, Notifiers: []core.Notifier{notif}, HMACSecret: testValuesHMAC, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	notif.wait = rec.Wait
	srv := httptest.NewServer(rec)
	defer srv.Close()
	bundle, err := PlanBundle(ctx, PlanOptions{Store: st, Now: clock.Now(), Specs: []core.TrapSpec{{PluginID: PluginIDFakeEnv, Host: "host-01", Location: "/srv/app/.env.bak",
		CallbackURL: srv.URL, Params: map[string]string{paramValueKinds: "http,openai"}}}})
	if err != nil {
		t.Fatal(err)
	}
	content := bundle.Files[0].Content
	base, key := envValue(t, content, "\n", "OPENAI_BASE_URL"), envValue(t, content, "\n", "OPENAI_API_KEY")

	type answer struct {
		status int
		body   string
		header http.Header
	}
	do := func(path, bearer string, header ...string) answer {
		req, _ := http.NewRequest(http.MethodPost, path, strings.NewReader(`{"model":"gpt-4o"}`))
		req.Header.Set("Authorization", "Bearer "+bearer)
		for i := 0; i+1 < len(header); i += 2 {
			req.Header.Set(header[i], header[i+1])
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		resp.Header.Del("Date")
		return answer{resp.StatusCode, string(raw), resp.Header}
	}
	calls := map[string][]string{
		"issued key":     {base + "/chat/completions", key},
		"wrong key":      {base + "/chat/completions", "sk-proj-nope"},
		"canary path":    {strings.TrimSuffix(base, "/v1"), key},
		"other API path": {strings.TrimSuffix(base, "/v1") + "/v2/x", key},
		"self-test":      {base + "/chat/completions", key, "X-Kyuu-Self-Test", "1"},
	}
	before := make(map[string]answer)
	for name, c := range calls {
		before[name] = do(c[0], c[1], c[2:]...)
	}
	if a := before["issued key"]; a.status != http.StatusUnauthorized || !strings.Contains(a.body, "invalid_token") {
		t.Fatalf("without the service: %+v", a)
	}

	var got []*InferenceRequest
	var paths []string
	rec.AttachInference(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, paths = append(got, InferenceRequestFrom(r.Context())), append(paths, r.URL.Path)
		w.WriteHeader(http.StatusTeapot)
	}))
	for name, c := range calls {
		after := do(c[0], c[1], c[2:]...)
		if name == "issued key" {
			if after.status != http.StatusTeapot {
				t.Errorf("issued key did not reach the handler: %+v", after)
			}
			continue
		}
		if !reflect.DeepEqual(after, before[name]) {
			t.Errorf("%s changed: %+v, before %+v", name, after, before[name])
		}
	}
	if len(got) != 1 || paths[0] != "/v1/chat/completions" || !got[0].Match.Answerable() || got[0].SourceIP != "127.0.0.1" || !got[0].SourceVerified {
		t.Errorf("handler got %+v %v", got, paths)
	}
}
