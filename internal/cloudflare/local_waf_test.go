package cloudflare

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/security"
)

type recordingLocalWAFRunner struct {
	mu    sync.Mutex
	calls [][]string
	stub  func(binary string, args ...string) ([]byte, error)
}

func (r *recordingLocalWAFRunner) Run(_ context.Context, binary string, args ...string) ([]byte, error) {
	r.mu.Lock()
	r.calls = append(r.calls, append([]string{binary}, args...))
	fn := r.stub
	r.mu.Unlock()
	if fn != nil {
		return fn(binary, args...)
	}
	return []byte("syntax is ok"), nil
}

func (r *recordingLocalWAFRunner) snapshotCalls() [][]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([][]string, len(r.calls))
	copy(out, r.calls)
	return out
}

func TestLocalWAFDriverGuardsApplyRollbackAndExpiry(t *testing.T) {
	_, ledger := openTestVaultAndLedger(t)

	// Reject unsafe drop-in dirs and non-allowlisted binaries.
	for _, badDir := range []string{"/", "/etc", "/etc/nginx", "/etc/caddy", "relative/dir", "/tmp/../etc/nginx"} {
		if _, err := NewLocalWAFDriver(LocalWAFConfig{
			Enabled:    true,
			Engine:     "nginx",
			SnippetDir: badDir,
			Ledger:     ledger,
		}); !errors.Is(err, ErrLocalWAFUnsafeDir) {
			t.Fatalf("dir %q: expected ErrLocalWAFUnsafeDir, got %v", badDir, err)
		}
	}
	if _, err := NewLocalWAFDriver(LocalWAFConfig{
		Enabled:    true,
		Engine:     "nginx",
		SnippetDir: t.TempDir(),
		BinaryPath: "/bin/sh",
		Ledger:     ledger,
	}); !errors.Is(err, ErrInvalidWAFRuleSpec) {
		t.Fatalf("expected shell binary rejection, got %v", err)
	}

	dir := filepath.Join(t.TempDir(), "kyuu-waf.d")
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	runner := &recordingLocalWAFRunner{}

	drv, err := NewLocalWAFDriver(LocalWAFConfig{
		Enabled:    true,
		Engine:     "local_nginx",
		SnippetDir: dir,
		ConfigPath: "/etc/nginx/nginx.conf",
		BinaryPath: "/usr/sbin/nginx",
		Runner:     runner,
		Ledger:     ledger,
		Clock:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewLocalWAFDriver: %v", err)
	}

	ctx := context.Background()
	spec := WAFRuleSpec{
		Action: WAFActionBlock,
		Predicate: WAFRulePredicate{
			PathPrefixes:      []string{"/graphql"},
			UserAgentContains: []string{"artex-enrich"},
		},
		TTL:    2 * time.Hour,
		Reason: "block ARTEX GraphQL probe",
	}

	// 1. Apply rule -> syntax test -> reload -> inspect.
	applied, err := drv.UpsertRule(ctx, spec, WAFRuleGuard{}, AutoDefenseApproverID)
	if err != nil {
		t.Fatalf("UpsertRule: %v", err)
	}
	if applied.Backend != WAFBackendLocalNginx || !strings.HasPrefix(applied.RuleID, "lwaf_") {
		t.Fatalf("unexpected applied rule: %+v", applied)
	}
	snippetFile := filepath.Join(dir, "kyuu-waf-"+applied.RuleID+".conf")
	rawV1, err := os.ReadFile(snippetFile)
	if err != nil || !strings.Contains(string(rawV1), "artex-enrich") {
		t.Fatalf("expected snippet file with UA rule: err=%v body=%q", err, string(rawV1))
	}
	calls := runner.snapshotCalls()
	if len(calls) != 2 || calls[0][3] != "-T" || calls[1][3] != "-s" {
		t.Fatalf("expected nginx -T then reload, got %v", calls)
	}

	live, err := drv.Inspect(ctx)
	if err != nil || len(live) != 1 || live[0].RuleID != applied.RuleID {
		t.Fatalf("Inspect: %+v err=%v", live, err)
	}

	// 2. Update same RuleID when nginx -T FAILS -> must restore v1 snippet and skip reload!
	runner.stub = func(binary string, args ...string) ([]byte, error) {
		for _, a := range args {
			if a == "-T" {
				return []byte("nginx: invalid directive"), errors.New("exit 1")
			}
		}
		return nil, nil
	}
	specUpdate := spec
	specUpdate.RuleID = applied.RuleID
	specUpdate.Predicate.UserAgentContains = []string{"pentagi-v2"}
	if _, err := drv.UpsertRule(ctx, specUpdate, WAFRuleGuard{}, AutoDefenseApproverID); !errors.Is(err, ErrLocalWAFValidationFailed) {
		t.Fatalf("expected ErrLocalWAFValidationFailed, got %v", err)
	}
	rawAfterFail, _ := os.ReadFile(snippetFile)
	if string(rawAfterFail) != string(rawV1) {
		t.Fatalf("failed syntax check did not restore previous snippet!\ngot:\n%s\nwant:\n%s", string(rawAfterFail), string(rawV1))
	}

	// 3. Update succeeds, then RollbackRule restores v1!
	runner.stub = nil
	updated, err := drv.UpsertRule(ctx, specUpdate, WAFRuleGuard{}, AutoDefenseApproverID)
	if err != nil || !updated.WasUpdated {
		t.Fatalf("update failed: %+v err=%v", updated, err)
	}
	rawV2, _ := os.ReadFile(snippetFile)
	if !strings.Contains(string(rawV2), "pentagi-v2") {
		t.Fatalf("expected updated snippet content")
	}
	restoredPrev, err := drv.RollbackRule(ctx, applied.RuleID, "operator")
	if err != nil || !restoredPrev {
		t.Fatalf("RollbackRule: restoredPrev=%v err=%v", restoredPrev, err)
	}
	rawRestored, _ := os.ReadFile(snippetFile)
	if string(rawRestored) != string(rawV1) {
		t.Fatalf("RollbackRule did not restore v1 snippet")
	}

	// 4. Reload failure on new rule rolls back newly written file.
	runner.stub = func(binary string, args ...string) ([]byte, error) {
		for _, a := range args {
			if a == "reload" {
				return []byte("reload failed"), errors.New("exit 1")
			}
		}
		return []byte("ok"), nil
	}
	if _, err := drv.UpsertRule(ctx, WAFRuleSpec{
		Action:    WAFActionBlock,
		Predicate: WAFRulePredicate{SourceIPs: []string{"203.0.113.88"}},
		TTL:       time.Hour,
	}, WAFRuleGuard{}, AutoDefenseApproverID); !errors.Is(err, ErrLocalWAFReloadFailed) {
		t.Fatalf("expected ErrLocalWAFReloadFailed, got %v", err)
	}
	liveAfterReloadFail, _ := drv.Inspect(ctx)
	if len(liveAfterReloadFail) != 1 {
		t.Fatalf("failed reload should not leave orphaned rule; got %d rules", len(liveAfterReloadFail))
	}

	// 5. The proxy can hold the rule in spite of the error, so the next pass reloads it.
	runner.stub = nil
	reloads := len(runner.snapshotCalls())
	if ids, err := drv.RevokeExpired(ctx, now); err != nil || len(ids) != 0 || len(runner.snapshotCalls()) == reloads {
		t.Fatalf("after a failed reload: %v err=%v", ids, err)
	}

	// 6. RevokeExpired removes expired rules cleanly.
	expired, err := drv.RevokeExpired(ctx, now.Add(3*time.Hour))
	if err != nil || len(expired) != 1 || expired[0] != applied.RuleID {
		t.Fatalf("RevokeExpired: %v err=%v", expired, err)
	}
	if _, err := os.Stat(snippetFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired snippet file should be removed, stat err=%v", err)
	}

	if err := ledger.Verify(); err != nil {
		t.Fatalf("ledger tampered: %v", err)
	}
}

func TestLocalWAFDriverCaddy(t *testing.T) {
	_, ledger := openTestVaultAndLedger(t)
	runner := &recordingLocalWAFRunner{}
	dir := filepath.Join(t.TempDir(), "caddy-waf.d")
	drv, err := NewLocalWAFDriver(LocalWAFConfig{
		Enabled:    true,
		Engine:     "caddy",
		SnippetDir: dir,
		ConfigPath: "/etc/caddy/Caddyfile",
		BinaryPath: "/usr/bin/caddy",
		Runner:     runner,
		Ledger:     ledger,
	})
	if err != nil {
		t.Fatalf("NewLocalWAFDriver caddy: %v", err)
	}
	applied, err := drv.UpsertRule(context.Background(), WAFRuleSpec{
		Action:    WAFActionRateLimit,
		Predicate: WAFRulePredicate{SourceIPs: []string{"198.51.100.7"}, PathPrefixes: []string{"/api/v1/models"}},
		RateLimit: &WAFRateLimitSpec{RequestsPerPeriod: 30, PeriodSeconds: 60},
		TTL:       time.Hour,
	}, WAFRuleGuard{}, AutoDefenseApproverID)
	if err != nil {
		t.Fatalf("caddy UpsertRule: %v", err)
	}
	if applied.Backend != WAFBackendLocalCaddy {
		t.Fatalf("expected local_caddy backend, got %q", applied.Backend)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "kyuu-waf-"+applied.RuleID+".caddy"))
	if err != nil || !strings.Contains(string(raw), "redir @kyuu_waf_") || !strings.Contains(string(raw), "429") {
		t.Fatalf("unexpected caddy snippet: err=%v body=%q", err, string(raw))
	}
	calls := runner.snapshotCalls()
	if len(calls) != 4 || calls[1][1] != "validate" || calls[2][1] != "adapt" || calls[3][1] != "reload" {
		t.Fatalf("expected caddy validate, adapt and reload, got %v", calls)
	}
	if !strings.Contains(string(raw), " remote_ip 198.51.100.7") {
		t.Fatalf("not the address of the client: %s", raw)
	}

	// Behind a proxy, only client_ip has the visitor.
	runner.stub = func(string, ...string) ([]byte, error) {
		out := `{"trusted_proxies":{"source":"static"}}`
		files, _ := filepath.Glob(dir + "/*.caddy")
		for _, f := range files {
			out += filepath.Base(f)
		}
		return []byte(strings.ReplaceAll(out, "-", "_")), nil
	}
	one := blockScanner
	one.Predicate.SourceIPs = []string{"198.51.100.8"}
	behind, err := drv.UpsertRule(context.Background(), one, WAFRuleGuard{}, AutoDefenseApproverID)
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "kyuu-waf-"+behind.RuleID+".caddy")); strings.Contains(string(raw), "remote_ip") || !strings.Contains(string(raw), "client_ip") {
		t.Fatalf("behind a proxy: %s", raw)
	}
	if _, err := drv.RollbackRule(context.Background(), behind.RuleID, AutoDefenseApproverID); err != nil {
		t.Fatal(err)
	}

	// A Caddyfile that does not import the directory.
	runner.stub = func(_ string, args ...string) ([]byte, error) { return []byte(`{"apps":{}}`), nil }
	if _, err := drv.UpsertRule(context.Background(), blockScanner, WAFRuleGuard{}, AutoDefenseApproverID); !errors.Is(err, ErrLocalWAFNotRead) {
		t.Fatalf("a rule that Caddy does not read: %v", err)
	}
	if live, err := drv.Inspect(context.Background()); err != nil || len(live) != 1 {
		t.Fatalf("Inspect: %+v err=%v", live, err)
	}
}

// nginx and Caddy cannot challenge or count. A rule that should let visitors through must not become a refusal for all.
func TestLocalWAFDoesNotTurnEveryoneAway(t *testing.T) {
	login := WAFRulePredicate{PathPrefixes: []string{"/login"}}
	from := WAFRulePredicate{PathPrefixes: []string{"/login"}, SourceIPs: []string{"198.51.100.7"}}
	for _, backend := range []string{WAFBackendLocalNginx, WAFBackendLocalCaddy} {
		for _, tc := range []struct {
			name string
			spec WAFRuleSpec
			ok   bool
		}{
			{"challenge", WAFRuleSpec{Action: WAFActionManagedChallenge, Predicate: login}, false},
			{"default action", WAFRuleSpec{Predicate: login}, false},
			{"rate limit", WAFRuleSpec{Action: WAFActionRateLimit, Predicate: login}, false},
			{"block above a rate", WAFRuleSpec{Action: WAFActionBlock, Predicate: login, RateLimit: &WAFRateLimitSpec{RequestsPerPeriod: 30}}, false},
			{"header that proxies add", WAFRuleSpec{Predicate: WAFRulePredicate{HeaderExists: []string{"X-Forwarded-Host"}}}, false},
			{"challenge one source", WAFRuleSpec{Action: WAFActionManagedChallenge, Predicate: from}, true},
			{"limit one source", WAFRuleSpec{Action: WAFActionRateLimit, Predicate: from}, true},
			{"challenge one user agent", WAFRuleSpec{Predicate: WAFRulePredicate{UserAgentContains: []string{"sqlmap"}}}, true},
			{"block a page", WAFRuleSpec{Action: WAFActionBlock, Predicate: login}, true},
			{"block all browsers", WAFRuleSpec{Action: WAFActionBlock, Predicate: WAFRulePredicate{UserAgentContains: []string{"sqlmap", "Mozilla"}}}, false},
			{"block all browsers by a header", WAFRuleSpec{Action: WAFActionBlock, Predicate: WAFRulePredicate{HeaderMatches: map[string]string{"User-Agent": "like gecko"}}}, false},
			{"limit all browsers", WAFRuleSpec{Action: WAFActionRateLimit, Predicate: WAFRulePredicate{UserAgentContains: []string{"AppleWebKit"}}}, false},
			{"block what browsers send", WAFRuleSpec{Action: WAFActionBlock, Predicate: WAFRulePredicate{HeaderExists: []string{"Priority"}}}, false},
			{"block all browsers on a page", WAFRuleSpec{Action: WAFActionBlock, Predicate: WAFRulePredicate{UserAgentContains: []string{"Mozilla"}, PathPrefixes: []string{"/login"}}}, true},
			{"block one version of a browser", WAFRuleSpec{Action: WAFActionBlock, Predicate: WAFRulePredicate{UserAgentContains: []string{"Chrome/91.0.4472"}}}, true},
		} {
			tc.spec.Backend = backend
			if _, _, err := ValidateWAFRuleSpec(tc.spec, WAFRuleGuard{}); (err == nil) != tc.ok {
				t.Errorf("%s on %s: %v", tc.name, backend, err)
			}
		}
	}
}

// The rule has to end while KYUU does not run as well, so nginx reads the clock.
func TestNginxRuleEndsWithoutKYUU(t *testing.T) {
	condition := regexp.MustCompile(`if \(\$msec ~ "([^"]+)"\) \{\n    set \$kyuu_waf_rule 0;`)
	for _, expiry := range []int64{1798154030, 1798154039, 1799999999, 1800000000, 1899999990, 2999999999} {
		snippet := CompileNginxWAFRule("rule", WAFRuleSpec{Action: WAFActionBlock, Predicate: WAFRulePredicate{PathPrefixes: []string{"/login"}}}, time.Unix(expiry, 0))
		m := condition.FindStringSubmatch(snippet)
		if m == nil {
			t.Fatalf("no lifetime:\n%s", snippet)
		}
		over := regexp.MustCompile(m[1])
		for _, d := range []int64{-1e9, -1e6, -86400, -3600, -61, -10, -9, -1, 0, 1, 9, 10, 11, 61, 3600, 86400, 1e6, 1e9} {
			if msec := fmt.Sprintf("%d.125", expiry+d); over.MatchString(msec) != (d >= 0) {
				t.Errorf("expiry %d: at %s over is %v", expiry, msec, over.MatchString(msec))
			}
		}
	}
}

func TestLocalWAFDriverRevokeExpiredRestoresUpdatedSnippet(t *testing.T) {
	_, ledger := openTestVaultAndLedger(t)
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	runner := &recordingLocalWAFRunner{}
	dir := filepath.Join(t.TempDir(), "kyuu-waf-expire.d")

	drv, err := NewLocalWAFDriver(LocalWAFConfig{
		Enabled:    true,
		Engine:     "nginx",
		SnippetDir: dir,
		BinaryPath: "/usr/sbin/nginx",
		Runner:     runner,
		Ledger:     ledger,
		Clock:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewLocalWAFDriver: %v", err)
	}

	ctx := context.Background()
	v1, err := drv.UpsertRule(ctx, WAFRuleSpec{
		Action:    WAFActionManagedChallenge,
		Predicate: WAFRulePredicate{PathPrefixes: []string{"/graphql"}, UserAgentContains: []string{"artex-v1"}},
		TTL:       24 * time.Hour,
		Reason:    "v1 rule",
	}, WAFRuleGuard{}, AutoDefenseApproverID)
	if err != nil {
		t.Fatalf("UpsertRule v1: %v", err)
	}
	snippetFile := filepath.Join(dir, "kyuu-waf-"+v1.RuleID+".conf")
	v1Bytes, err := os.ReadFile(snippetFile)
	if err != nil {
		t.Fatalf("read v1 snippet: %v", err)
	}

	// Update same rule with a shorter 2h TTL.
	v2, err := drv.UpsertRule(ctx, WAFRuleSpec{
		RuleID:    v1.RuleID,
		Action:    WAFActionBlock,
		Predicate: WAFRulePredicate{PathPrefixes: []string{"/graphql"}, UserAgentContains: []string{"artex-v2"}},
		TTL:       2 * time.Hour,
		Reason:    "v2 overlay",
	}, WAFRuleGuard{}, AutoDefenseApproverID)
	if err != nil || !v2.WasUpdated {
		t.Fatalf("UpsertRule v2: %+v err=%v", v2, err)
	}

	// Advance clock by 3h: v2 expires, so RevokeExpired MUST restore v1 snippet instead of deleting the file!
	expired, err := drv.RevokeExpired(ctx, now.Add(3*time.Hour))
	if err != nil || len(expired) != 1 || expired[0] != v1.RuleID {
		t.Fatalf("RevokeExpired v2: %v err=%v", expired, err)
	}
	restoredBytes, err := os.ReadFile(snippetFile)
	if err != nil {
		t.Fatalf("expected v1 snippet to remain after updated overlay expired, err=%v", err)
	}
	if string(restoredBytes) != string(v1Bytes) {
		t.Fatalf("RevokeExpired did not restore previous snippet!\ngot:\n%s\nwant:\n%s", string(restoredBytes), string(v1Bytes))
	}

	// Advance clock past v1's 24h TTL: now v1 itself expires and is deleted cleanly.
	expired2, err := drv.RevokeExpired(ctx, now.Add(25*time.Hour))
	if err != nil || len(expired2) != 1 {
		t.Fatalf("RevokeExpired v1: %v err=%v", expired2, err)
	}
	if _, err := os.Stat(snippetFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected snippet removed after original v1 TTL expired, err=%v", err)
	}
}

// fakeProxy holds the rules that it read at its last reload, like a real one.
type fakeProxy struct {
	dir   string
	rules string
	down  bool   // it does not run, so that a reload fails
	cut   func() // runs while the proxy reloads
}

func (p *fakeProxy) Run(ctx context.Context, _ string, args ...string) ([]byte, error) {
	if !slices.Contains(args, "reload") {
		return []byte("ok"), ctx.Err()
	}
	if p.down {
		return []byte("connection refused"), errors.New("exit 1")
	}
	files, _ := filepath.Glob(filepath.Join(p.dir, "*.caddy"))
	p.rules = strings.Join(files, "\n")
	if p.cut != nil {
		p.cut()
	}
	return nil, ctx.Err()
}

func newFakeProxy(t *testing.T) (proxy *fakeProxy, d *LocalWAFDriver, ledgerPath string) {
	t.Helper()
	dir := t.TempDir()
	ledgerPath = filepath.Join(dir, "ledger.jsonl")
	ledger, err := security.OpenLedger(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(conf, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	proxy = &fakeProxy{dir: filepath.Join(dir, "kyuu-waf.d")}
	d, err = NewLocalWAFDriver(LocalWAFConfig{Enabled: true, Engine: "caddy", SnippetDir: proxy.dir, ConfigPath: conf, Runner: proxy, Ledger: ledger})
	if err != nil {
		t.Fatal(err)
	}
	return proxy, d, ledgerPath
}

var blockScanner = WAFRuleSpec{Action: WAFActionBlock, TTL: time.Hour, Predicate: WAFRulePredicate{UserAgentContains: []string{"sqlmap"}}}

// Caddy does not start with a rule file that it cannot read. The file has to go although Caddy is down and the ledger is
// broken, and Caddy has to be reloaded once it is back.
func TestLocalWAFRuleIsRemovedWhateverFails(t *testing.T) {
	ctx := context.Background()
	for name, remove := range map[string]func(*LocalWAFDriver, string) error{
		"rolled back": func(d *LocalWAFDriver, id string) error { _, err := d.RollbackRule(ctx, id, "alice"); return err },
		"over": func(d *LocalWAFDriver, _ string) error {
			_, err := d.RevokeExpired(ctx, time.Now().Add(2*time.Hour))
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			proxy, d, ledger := newFakeProxy(t)
			rule, err := d.UpsertRule(ctx, blockScanner, WAFRuleGuard{}, "alice")
			if err != nil || !strings.Contains(proxy.rules, rule.RuleID) {
				t.Fatalf("%v; the proxy has %q", err, proxy.rules)
			}
			raw, err := os.ReadFile(ledger)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(ledger, append(raw, "{}\n"...), 0o600); err != nil {
				t.Fatal(err)
			}

			proxy.down = true
			if err := remove(d, rule.RuleID); !errors.Is(err, ErrLocalWAFRemovalPending) {
				t.Errorf("without the proxy: %v", err)
			}
			if live, err := d.Inspect(ctx); err != nil || len(live) != 0 {
				t.Errorf("still there: %+v %v", live, err)
			}
			proxy.down = false
			if _, err := d.RevokeExpired(ctx, time.Now()); err != nil || proxy.rules != "" {
				t.Errorf("the proxy has %q (%v)", proxy.rules, err)
			}
			if left, _ := os.ReadDir(proxy.dir); len(left) != 0 {
				t.Errorf("left: %v", left)
			}
		})
	}
}

// The browser of the person who approves can go away while the proxy reloads.
func TestLocalWAFWriteOutlivesItsRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	proxy, d, _ := newFakeProxy(t)
	proxy.cut = cancel
	rule, err := d.UpsertRule(ctx, blockScanner, WAFRuleGuard{}, "alice")
	if err != nil || !strings.Contains(proxy.rules, rule.RuleID) {
		t.Fatalf("%v; the proxy has %q", err, proxy.rules)
	}
}

// The proxy can run as an account of its own.
func TestLocalWAFFilesAreOpenLikeTheConfiguration(t *testing.T) {
	proxy, d, _ := newFakeProxy(t)
	if err := os.Mkdir(proxy.dir, 0o750); err != nil { // as earlier versions did
		t.Fatal(err)
	}
	rule, err := d.UpsertRule(context.Background(), blockScanner, WAFRuleGuard{}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{proxy.dir: 0o755, d.snippetPath(rule.RuleID): 0o644, d.metaPath(rule.RuleID): 0o600} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: %v, want %v (%v)", path, info.Mode(), want, err)
		}
	}
}
