package traps

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// giveaway matches what tells a reader that a file or an answer is a decoy, and a value nobody filled in.
var giveaway = regexp.MustCompile(`(?i)canary|decoy|honey|trap|bait|fake|tarpit|kyuu|thinkst|<[a-z_]+_[a-z_]+>`)

func requireNoGiveaway(t *testing.T, what, content string) {
	t.Helper()
	if m := giveaway.FindString(content); m != "" {
		t.Errorf("%s says %q:\n%s", what, m, content)
	}
}

const quietCallback = "https://sync.example.com"

// awsTestKey holds the example key pair of the AWS documentation.
func awsTestKey(params map[string]string) map[string]string {
	out := map[string]string{"access_key_id": "AKIAIOSFODNN7EXAMPLE", "secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
	for k, v := range params {
		out[k] = v
	}
	return out
}

func TestFilesOnTheServerDoNotSayWhatTheyAre(t *testing.T) {
	values := map[string]string{
		paramValueKinds:   strings.Join([]string{ValueKindHTTP, ValueKindOpenAI, ValueKindLLMGateway, ValueKindPostgres, ValueKindSMTP}, ","),
		paramListenerHost: "db.example.com",
	}
	token := "aws_111122223333444455556666"
	reg := core.NewRegistry()
	if err := RegisterAll(reg); err != nil {
		t.Fatal(err)
	}
	for name, spec := range map[string]core.TrapSpec{
		"env file":              {PluginID: PluginIDFakeEnv, Params: values},
		"runbook":               {PluginID: PluginIDFakeOpsDoc, Params: values},
		"AWS key":               {PluginID: PluginIDAWSCanary, Params: awsTestKey(map[string]string{"token_id": token})},
		"AWS key from Thinkst":  {PluginID: PluginIDAWSCanary, Params: awsTestKey(map[string]string{"token_id": token, "mode": "thinkst"})},
		"host name for Thinkst": {PluginID: PluginIDAWSCanary, Params: map[string]string{"canary_kind": "dns", "dns_domain": "db.example.com"}},
	} {
		for _, platform := range []string{"", core.PlatformWindows} {
			t.Run(name+" "+platform, func(t *testing.T) {
				spec := spec
				spec.Platform, spec.Host, spec.CallbackURL = platform, "web-01", quietCallback
				plugin, _ := reg.TrapPlugin(spec.PluginID)
				_, files, err := plugin.Issue(spec)
				if err != nil {
					t.Fatal(err)
				}
				if len(files) != 1 {
					t.Errorf("%d files, want the decoy alone: %+v", len(files), files)
				}
				for _, f := range files {
					requireNoGiveaway(t, "the path", f.Path)
					requireNoGiveaway(t, f.Path, f.Content)
				}
			})
		}
	}
}

func TestAnswersOnPublicRoutesDoNotSayWhatTheyAre(t *testing.T) {
	salt := perSourceSalt(testValuesHMAC, testExternalToken)
	vals := externalValueSet(salt, "203.0.113.0/24", true)
	target := listenerTarget{Host: "db.example.com", PostgresPort: 5432, SMTPPort: 587}
	apiBase := buildCallbackURL(quietCallback, "external", testExternalToken)
	created := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	for _, route := range append(DefaultProxyDecoyRoutes(), AntiARTEXProxyDecoyRoutes()...) {
		requireNoGiveaway(t, route, string(renderExternalRouteBody(route, vals, target, apiBase, created, 0).Body))
	}
	requireNoGiveaway(t, "the archive", renderDecoyDump("adm_0123456789abcdef", apiBase, created))

	robots, err := RenderRobotsDecoyBait(quietCallback, nil)
	if err != nil {
		t.Fatal(err)
	}
	requireNoGiveaway(t, "robots.txt", robots)
	llms, err := RenderLLMsDecoyBait(quietCallback, "pay-api")
	if err != nil {
		t.Fatal(err)
	}
	requireNoGiveaway(t, "llms.txt", llms)
}

// Decoys that were placed before v0.8 call /canary/. They report as the ones placed now.
func TestCallbacksOfOldAndNewDecoys(t *testing.T) {
	for _, tc := range []struct {
		plugin core.TrapPlugin
		params map[string]string
		kind   core.TrapEventKind
	}{
		{FakeEnvPlugin{}, nil, core.TrapEventIntrusion},
		{FakeOpsDocPlugin{}, nil, core.TrapEventIntrusion},
		{ProxyRoutePlugin{}, nil, core.TrapEventRecon},
	} {
		// The last one is for a callback address with a path of its own.
		for _, prefix := range []string{callbackPrefix, "/canary/", "/in" + callbackPrefix} {
			t.Run(tc.plugin.ID()+prefix, func(t *testing.T) {
				st := openTestStore(t)
				rec, err := NewReceiver(ReceiverConfig{Store: st})
				if err != nil {
					t.Fatal(err)
				}
				srv := httptest.NewServer(rec)
				defer srv.Close()
				bundle, err := PlanBundle(context.Background(), PlanOptions{Store: st, Specs: []core.TrapSpec{{
					PluginID: tc.plugin.ID(), Host: "web-01", CallbackURL: srv.URL, Params: tc.params,
				}}})
				if err != nil {
					t.Fatal(err)
				}
				trap := bundle.Traps[0]
				u, err := url.Parse(trap.CallbackURL)
				if err != nil || !strings.HasPrefix(u.Path, callbackPrefix) {
					t.Fatalf("the decoy calls %q, want a path under %s", trap.CallbackURL, callbackPrefix)
				}
				u.Path = prefix + strings.TrimPrefix(u.Path, callbackPrefix)

				resp, err := http.Get(u.String())
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				requireNoGiveaway(t, "the answer", string(body))
				for k, v := range resp.Header {
					requireNoGiveaway(t, "a header of the answer", k+": "+strings.Join(v, ","))
				}
				evs, err := st.ListTrapEvents(context.Background(), store.TrapEventFilter{TrapID: trap.ID})
				if err != nil || len(evs) != 1 || evs[0].Kind != tc.kind {
					t.Errorf("events = %+v %v, want one %s", evs, err, tc.kind)
				}
			})
		}
	}
}

// A Worker deployed with v0.7.1 takes the path of a new decoy for a public route. The decoy itself decides.
func TestAnOldWorkerReportsNewDecoys(t *testing.T) {
	st, secret, now := openTestStore(t), []byte("kyuu-test-hmac-secret-32-bytes-ok"), time.Now().UTC()
	rec, err := NewReceiver(ReceiverConfig{Store: st, HMACSecret: secret, RequireWorkerHMACOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := PlanBundle(context.Background(), PlanOptions{Store: st, Specs: []core.TrapSpec{{
		PluginID: PluginIDFakeEnv, Host: "web-01", CallbackURL: quietCallback,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	path := CallbackPath("internal", bundle.Traps[0].TokenID) + "/sync"
	body := []byte(`{"schema_version":"1.0","event_id":"ev-1","tier":"external","decoy_kind":"proxy_decoy_route","decoy_id":"route:` + path + `",
		"source":{"ip":"198.51.100.42"},"user_agent":"curl/8.5.0","request_summary":{"method":"POST","path":"` + path + `","host":"sync.example.com"}}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/traps/callback", bytes.NewReader(body))
	stamp := strconv.FormatInt(now.Unix(), 10)
	req.Header.Set("X-Kyuu-Timestamp", stamp)
	req.Header.Set("X-Kyuu-Signature", SignWorkerPayload(secret, stamp, body))
	rec.ServeHTTP(httptest.NewRecorder(), req)
	if got := rec.ActiveIntrusions(); len(got) != 1 || got[0].Trap.ID != bundle.Traps[0].ID {
		t.Errorf("alerts = %+v, want one for %s", got, bundle.Traps[0].ID)
	}
}

// The Cloudflare Worker tells an internal decoy from a public route by the path, old or new.
func TestWorkerReadsOldAndNewCallbackPaths(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	const script = `
import { readFileSync } from "node:fs";
const src = readFileSync(process.argv[1], "utf8");
const worker = (await import("data:text/javascript;base64," + Buffer.from(src).toString("base64"))).default;
let sent;
globalThis.fetch = async (url, init) => { sent = JSON.parse(init.body); return new Response(""); };
const env = { KYUU_WEBHOOK_URL: "https://ingest.example.com", KYUU_WEBHOOK_HMAC_SECRET: "test" };
for (const path of ["/relay/internal/tok_1", "/canary/internal/tok_1", "/relay/doc/doc_1", "/canary/doc/doc_1", "/relay/external/ext_1", "/canary/external/ext_1", "/.env"]) {
  const res = await worker.fetch(new Request("https://sync.example.com" + path), env, null);
  console.log(path, sent.tier, sent.decoy_id, res.status);
}`
	cmd := exec.Command(node, "--input-type=module", "-e", script, "--", "../../workers/cloudflare-canary/worker.js")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	const want = `/relay/internal/tok_1 internal tok_1 401
/canary/internal/tok_1 internal tok_1 401
/relay/doc/doc_1 internal doc_1 401
/canary/doc/doc_1 internal doc_1 401
/relay/external/ext_1 external ext_1 404
/canary/external/ext_1 external ext_1 404
/.env external route:/.env 404
`
	if string(out) != want {
		t.Errorf("got:\n%s\nwant:\n%s", out, want)
	}
}

// Without the key of the IAM user the file would be a decoy that nobody can use and that says so.
func TestAWSKeyIsNeededBeforeTheFileIsPlaced(t *testing.T) {
	for _, params := range []map[string]string{
		{"mode": "cloudtrail"},
		{"mode": "cloudtrail", "access_key_id": "AKIAIOSFODNN7EXAMPLE"},
		awsTestKey(map[string]string{"mode": "cloudtrail"}), // CloudTrail names the user, and its name holds the token
		{"mode": "thinkst"},
		{"mode": "thinkst", "canary_kind": "dns"},
	} {
		if _, files, err := (AWSCanaryPlugin{}).Issue(core.TrapSpec{CallbackURL: quietCallback, Params: params}); err == nil {
			t.Errorf("%v: no error, files %+v", params, files)
		}
	}
}
