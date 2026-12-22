package app_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/app"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/decoyinference"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/traps"
)

// inferenceEnv is a minimal deployment with one internal decoy that holds an OpenAI key.
type inferenceEnv struct {
	g      app.GlobalOptions
	dir    string
	dbPath string
	key    string
	out    *lockedBuffer
}

func newInferenceEnv(t *testing.T, edit func(*core.Config)) *inferenceEnv {
	t.Helper()
	dir := t.TempDir()
	e := &inferenceEnv{dir: dir, dbPath: filepath.Join(dir, "kyuu.db"), out: &lockedBuffer{}}
	e.g = app.GlobalOptions{ConfigPath: filepath.Join(dir, "kyuu.yaml"), NoColor: true, NonInteractive: true, Passphrase: "inference-test-passphrase", Stdout: e.out, Stderr: io.Discard}
	cfg := core.DefaultConfig()
	cfg.LLM.Provider = "none"
	cfg.Storage.DBPath, cfg.Storage.VaultPath, cfg.Storage.LedgerPath = e.dbPath, filepath.Join(dir, "vault.enc"), filepath.Join(dir, "ledger.jsonl")
	cfg.Serve.ListenAddr = "127.0.0.1:0"
	cfg.Serve.CanaryHMACVaultRef = ""
	cfg.Traps.InferenceDecoy = core.InferenceDecoyConfig{Enabled: true, Modes: []string{"openai", "ollama"}, Capture: "full"}
	if edit != nil {
		edit(&cfg)
	}
	if err := core.SaveConfig(e.g.ConfigPath, &cfg); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(e.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	params, err := traps.DecoyDefaults{InferenceBaseURL: "https://ai.example.com"}.SpecParams()
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := traps.PlanBundle(context.Background(), traps.PlanOptions{Store: st, DefaultParams: params, Now: time.Now().UTC(),
		Specs: []core.TrapSpec{{PluginID: traps.PluginIDFakeEnv, Host: "host-01", Location: "/srv/app/.env.bak", CallbackURL: "https://canary.example.com"}}})
	if err != nil {
		t.Fatal(err)
	}
	e.key = envFileValue(t, bundle.Files[0].Content, "OPENAI_API_KEY")
	return e
}

// run starts fn with a ready channel and returns the address and a function that stops it.
func (e *inferenceEnv) run(t *testing.T, fn func(ctx context.Context, ready chan<- string) error) (string, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ready, done := make(chan string, 1), make(chan error, 1)
	go func() { done <- fn(ctx, ready) }()
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("service: %v", err)
			}
		case <-time.After(20 * time.Second):
			t.Error("service did not stop")
		}
	}
	t.Cleanup(stop)
	select {
	case addr := <-ready:
		return addr, stop
	case err := <-done:
		stopped = true
		t.Fatalf("service ended: %v\n%s", err, e.out.String())
	case <-time.After(20 * time.Second):
		t.Fatal("service did not start")
	}
	return "", nil
}

func (e *inferenceEnv) listen(t *testing.T, opts app.TrapInferenceListenOptions) (string, func()) {
	return e.run(t, func(ctx context.Context, ready chan<- string) error {
		opts.Addr, opts.ReadyCh = "127.0.0.1:0", ready
		return app.RunTrapInferenceListen(ctx, e.g, opts)
	})
}

func postChat(t *testing.T, base, key, prompt string) (int, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"model": "gpt-4o", "messages": []any{map[string]string{"role": "user", "content": prompt}}})
	req, _ := http.NewRequest(http.MethodPost, base+"/v1/chat/completions", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func databaseFiles(t *testing.T, path string) []byte {
	t.Helper()
	var all []byte
	for _, suffix := range []string{"", "-wal", "-shm"} {
		raw, err := os.ReadFile(path + suffix)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		all = append(all, raw...)
	}
	return all
}

func TestTrapInference_ListenAndCaptures(t *testing.T) {
	ctx := context.Background()
	e := newInferenceEnv(t, nil)
	addr, stop := e.listen(t, app.TrapInferenceListenOptions{})
	base := "http://" + addr

	if status, body := postChat(t, base, e.key, "MARKER-app-5512 log in to https://files.victim.example.com with password=Autumn88x"); status != 200 || !strings.Contains(body, `"object":"chat.completion"`) {
		t.Fatalf("chat = %d %s", status, body)
	}
	if status, _ := postChat(t, base, "sk-proj-wrongwrongwrongwrong", "hi"); status != 401 {
		t.Errorf("wrong key = %d", status)
	}
	if raw := databaseFiles(t, e.dbPath); bytes.Contains(raw, []byte("MARKER-app-5512")) || bytes.Contains(raw, []byte("Autumn88x")) || bytes.Contains(raw, []byte(e.key)) {
		t.Error("the database files hold request content or the key")
	}
	stop()
	out := e.out.String()
	assertCopyRules(t, "trap inference listen", out)
	for _, want := range []string{"listening on " + addr, "capture full", "retention 14 d", "Decoy keys · 2 in the trap store", "INTRUSION", "host-01"} {
		if !strings.Contains(out, want) {
			t.Errorf("output has no %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "MARKER-app-5512") {
		t.Error("request content was printed")
	}

	quiet := e.g
	quiet.JSON, quiet.Stdout = true, io.Discard
	list, err := app.RunTrapInferenceList(ctx, quiet, 0)
	if err != nil || len(list) != 1 {
		t.Fatalf("list = %+v, %v", list, err)
	}
	shown, err := app.RunTrapInferenceShow(ctx, quiet, list[0].ID)
	if err != nil || !strings.Contains(shown.Body, "MARKER-app-5512") || strings.Contains(shown.Body, "Autumn88x") {
		t.Fatalf("show = %+v, %v", shown, err)
	}
	var text bytes.Buffer
	plain := e.g
	plain.Stdout = &text
	if _, err := app.RunTrapInferenceList(ctx, plain, 0); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text.String(), "MARKER-app-5512") {
		t.Error("list prints request content")
	}
	if _, err := app.RunTrapInferenceShow(ctx, plain, list[0].ID); err != nil {
		t.Fatal(err)
	}
	sum, err := app.RunTrapInferenceSummary(ctx, plain)
	if err != nil || len(sum.Hosts) != 1 || sum.Hosts[0].Host != "files.victim.example.com" || sum.Hosts[0].WithKey != 1 {
		t.Errorf("summary = %+v, %v", sum, err)
	}
	assertCopyRules(t, "trap inference list, show, summary", text.String())

	// The wrong passphrase does not open a capture.
	wrong := quiet
	wrong.Passphrase = "another-passphrase"
	if _, err := app.RunTrapInferenceShow(ctx, wrong, list[0].ID); err == nil {
		t.Error("a capture was decrypted with a wrong passphrase")
	}

	// Every command removes expired captures first.
	later := quiet
	later.Now = func() time.Time { return time.Now().Add(15 * 24 * time.Hour) }
	if res, err := app.RunTrapInferencePurge(ctx, later); err != nil || res.Deleted != 1 {
		t.Errorf("purge = %+v, %v", res, err)
	}
	if _, err := app.RunTrapInferenceShow(ctx, quiet, list[0].ID); !errors.Is(err, decoyinference.ErrCaptureNotFound) {
		t.Errorf("show after purge = %v", err)
	}
	if bytes.Contains(databaseFiles(t, e.dbPath), []byte("files.victim.example.com")) {
		t.Error("purged metadata is still in the database files")
	}
	for name, call := range map[string]func() error{
		"no ID":   func() error { _, err := app.RunTrapInferenceDelete(ctx, quiet, "", false); return err },
		"both":    func() error { _, err := app.RunTrapInferenceDelete(ctx, quiet, "x", true); return err },
		"unknown": func() error { _, err := app.RunTrapInferenceDelete(ctx, quiet, "dic_x", false); return err },
	} {
		if call() == nil {
			t.Errorf("delete with %s succeeded", name)
		}
	}
	if res, err := app.RunTrapInferenceDelete(ctx, quiet, "", true); err != nil || res.Deleted != 0 {
		t.Errorf("delete --all on an empty store = %+v, %v", res, err)
	}
}

// A host without the KYUU database, vault, and HMAC secret answers the keys of an exported key file.
func TestTrapInference_SeparateHost(t *testing.T) {
	ctx := context.Background()
	main := newInferenceEnv(t, nil)
	keyFile := filepath.Join(main.dir, "keys.json")
	res, err := app.RunTrapInferenceExportKeys(ctx, main.g, keyFile)
	if err != nil || res.Keys != 2 {
		t.Fatalf("export = %+v, %v", res, err)
	}
	raw, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(keyFile)
	if info.Mode().Perm() != 0o600 || bytes.Contains(raw, []byte(main.key)) || bytes.Contains(raw, []byte("host-01")) {
		t.Errorf("key file mode %v:\n%s", info.Mode(), raw)
	}

	remote := newInferenceEnv(t, func(c *core.Config) { c.Traps.InferenceDecoy.Capture = "metadata" })
	_ = os.Remove(remote.dbPath) // no trap store
	addr, stop := remote.listen(t, app.TrapInferenceListenOptions{KeysPath: keyFile})
	if status, body := postChat(t, "http://"+addr, main.key, "see 203.0.113.80"); status != 200 {
		t.Errorf("exported key = %d %s", status, body)
	}
	if status, _ := postChat(t, "http://"+addr, remote.key, "x"); status != 401 {
		t.Errorf("key outside the file = %d", status)
	}
	stop()
	if out := remote.out.String(); !strings.Contains(out, "2 from the key file") || !strings.Contains(out, "INTRUSION") {
		t.Errorf("output:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(remote.dir, "vault.enc")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("capture metadata created a vault: %v", err)
	}

	bad := filepath.Join(main.dir, "bad.json")
	for _, content := range []string{"", "{}", `{"version":2,"keys":[]}`, `{"version":1,"keys":[]}`} {
		if err := os.WriteFile(bad, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := app.RunTrapInferenceListen(ctx, remote.g, app.TrapInferenceListenOptions{Addr: "127.0.0.1:0", KeysPath: bad}); err == nil {
			t.Errorf("key file %q accepted", content)
		}
	}
}

func TestTrapInference_ListenRequirements(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		edit func(*core.Config)
		want string
	}{
		"disabled": {func(c *core.Config) { c.Traps.InferenceDecoy = core.InferenceDecoyConfig{} }, "traps.inference_decoy.enabled"},
		"llm without provider": {func(c *core.Config) {
			c.Traps.InferenceDecoy.Responder, c.Traps.InferenceDecoy.LLMDailyTokens = "llm", 1000
		}, "llm.provider"},
	} {
		e := newInferenceEnv(t, tc.edit)
		if err := app.RunTrapInferenceListen(ctx, e.g, app.TrapInferenceListenOptions{Addr: "127.0.0.1:0"}); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// responder llm calls the configured provider and nothing else; --no-llm keeps every prompt on this host.
func TestTrapInference_LLMResponder(t *testing.T) {
	var calls atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if bytes.Contains(raw, []byte("untrusted data")) {
			calls.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"model":"stub","message":{"role":"assistant","content":"{\"reply\":\"Harbors shelter ships.\"}"},"done":true,"prompt_eval_count":200,"eval_count":12}`)
	}))
	defer provider.Close()
	edit := func(c *core.Config) {
		c.LLM.Provider, c.LLM.BaseURL, c.LLM.Model, c.LLM.NoLLM = "ollama", provider.URL, "stub", false
		c.Traps.InferenceDecoy.Responder, c.Traps.InferenceDecoy.LLMDailyTokens = "llm", 5000
	}
	e := newInferenceEnv(t, edit)
	addr, stop := e.listen(t, app.TrapInferenceListenOptions{})
	if _, body := postChat(t, "http://"+addr, e.key, "Describe the old harbor"); !strings.Contains(body, "Harbors shelter ships.") {
		t.Errorf("model answer missing: %s", body)
	}
	stop()
	if calls.Load() != 1 || !strings.Contains(e.out.String(), "prompts are sent to this provider") {
		t.Errorf("%d calls, output:\n%s", calls.Load(), e.out.String())
	}

	off := newInferenceEnv(t, edit)
	off.g.NoLLM = true
	addr, stop = off.listen(t, app.TrapInferenceListenOptions{})
	if status, body := postChat(t, "http://"+addr, off.key, "Describe the old harbor"); status != 200 || strings.Contains(body, "Harbors shelter ships.") {
		t.Errorf("--no-llm: %d %s", status, body)
	}
	stop()
	if calls.Load() != 1 {
		t.Error("--no-llm called the provider")
	}
}

func inferenceTables(t *testing.T, path string) int {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'decoy_inference%'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// kyuu serve runs the service only with listen_addr, and answers as before without the section.
func TestServe_InferenceDecoy(t *testing.T) {
	serve := func(e *inferenceEnv) (string, func()) {
		return e.run(t, func(ctx context.Context, ready chan<- string) error {
			return app.RunServe(ctx, e.g, app.ServeOptions{ReadyCh: ready, Interval: "24h"})
		})
	}
	callback := func(addr, key string) (int, string) {
		return postChat(t, "http://"+addr+"/canary/internal/tok_0123456789abcdef01234567", key, "hi")
	}

	off := newInferenceEnv(t, func(c *core.Config) { c.Traps.InferenceDecoy = core.InferenceDecoyConfig{} })
	addr, stop := serve(off)
	if status, body := callback(addr, off.key); status != 401 || !strings.Contains(body, "invalid_token") {
		t.Errorf("disabled: %d %s", status, body)
	}
	stop()
	if strings.Contains(off.out.String(), "inference") {
		t.Errorf("disabled output:\n%s", off.out.String())
	}
	if n := inferenceTables(t, off.dbPath); n != 0 {
		t.Errorf("a disabled service created %d tables", n)
	}

	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	inferenceAddr := free.Addr().String()
	_ = free.Close()
	on := newInferenceEnv(t, func(c *core.Config) { c.Traps.InferenceDecoy.ListenAddr = inferenceAddr })
	addr, stop = serve(on)
	if status, body := callback(addr, on.key); status != 200 || !strings.Contains(body, "chat.completion") {
		t.Errorf("callback URL: %d %s", status, body)
	}
	if status, body := callback(addr, "sk-proj-nope"); status != 401 || !strings.Contains(body, "invalid_token") {
		t.Errorf("callback URL with a wrong key: %d %s", status, body)
	}
	if status, _ := postChat(t, "http://"+inferenceAddr, on.key, "hi"); status != 200 {
		t.Errorf("service address: %d", status)
	}
	stop()
	quiet := on.g
	quiet.JSON, quiet.Stdout = true, io.Discard
	list, err := app.RunTrapInferenceList(context.Background(), quiet, 0)
	if err != nil || len(list) != 2 {
		t.Errorf("captures = %d, %v", len(list), err)
	}
	if out := on.out.String(); !strings.Contains(out, "decoy inference on "+inferenceAddr) || !strings.Contains(out, "INTRUSION") {
		t.Errorf("output:\n%s", out)
	}
	assertCopyRules(t, "serve", on.out.String())

	// After the section is removed, serve still deletes what has expired.
	updateTrapsConfig(t, on.g.ConfigPath, func(tc *core.TrapsConfig) { tc.InferenceDecoy = core.InferenceDecoyConfig{} })
	on.g.Now = func() time.Time { return time.Now().Add(15 * 24 * time.Hour) }
	_, stop = serve(on)
	stop()
	quiet.Now = nil
	if list, err := app.RunTrapInferenceList(context.Background(), quiet, 0); err != nil || len(list) != 0 {
		t.Errorf("expired captures = %d, %v", len(list), err)
	}
}
