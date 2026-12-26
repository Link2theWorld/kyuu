package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Link2theWorld/kyuu/internal/ad"
	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// syncOutput collects the output of a running kyuu serve.
type syncOutput struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (o *syncOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.Write(p)
}

func (o *syncOutput) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.String()
}

func partialAuditGlobals(cfgPath string, out io.Writer) GlobalOptions {
	return GlobalOptions{
		ConfigPath: cfgPath,
		Passphrase: "partial-audit-test-pass",
		NoLLM:      true,
		NoColor:    true,
		Stdout:     out,
		Stderr:     io.Discard,
		Now:        func() time.Time { return time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC) },
	}
}

// newPartialAuditConfig returns a config path and a config with storage next to it.
func newPartialAuditConfig(t *testing.T, targets ...core.TargetConfig) (string, core.Config) {
	t.Helper()
	cfgPath := filepath.Join(t.TempDir(), "kyuu.yaml")
	cfg := core.DefaultConfig()
	anchorStoragePaths(&cfg, cfgPath)
	cfg.Targets = targets
	return cfgPath, cfg
}

func savePartialAuditConfig(t *testing.T, cfgPath string, cfg *core.Config) {
	t.Helper()
	if err := core.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
}

func demoFixtureTarget(t *testing.T, id string) core.TargetConfig {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "..", "demo", "fixtures", id))
	if err != nil {
		t.Fatal(err)
	}
	return core.TargetConfig{ID: id, Type: core.TargetTypeFixture, FixturePath: dir}
}

// storedFindings returns every stored finding by fingerprint.
func storedFindings(t *testing.T, dbPath string) map[string]core.Finding {
	t.Helper()
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	list, err := st.ListFindings(context.Background(), store.FindingFilter{})
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]core.Finding, len(list))
	for _, f := range list {
		out[f.Fingerprint] = f
	}
	return out
}

func findingsByHost(findings []core.Finding) map[string][]core.Finding {
	out := make(map[string][]core.Finding)
	for _, f := range findings {
		out[f.Asset.Host] = append(out[f.Asset.Host], f)
	}
	return out
}

func requirePartial(t *testing.T, rep *core.AuditReport, err error) *PartialAuditError {
	t.Helper()
	var partial *PartialAuditError
	if !errors.As(err, &partial) {
		t.Fatalf("want *PartialAuditError, got %v", err)
	}
	if rep == nil {
		t.Fatal("partial audit returned no report")
	}
	if !reflect.DeepEqual(partial.Failed, rep.FailedSources) {
		t.Fatalf("error lists %+v, report lists %+v", partial.Failed, rep.FailedSources)
	}
	return partial
}

func testSSHKeyPEM(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}

func TestRunAuditContinuesPastFailedSSHTarget(t *testing.T) {
	knownHosts := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(knownHosts, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	web2 := core.TargetConfig{ID: "web-2", Type: core.TargetTypeSSH, Host: "192.0.2.30", PrivateKeyVaultRef: "web2_ro", KnownHostsPath: knownHosts}
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"), web2)
	var out bytes.Buffer
	g := partialAuditGlobals(cfgPath, &out)
	vault, err := OpenVaultIfNeeded(g, &cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.Set("web2_ro", testSSHKeyPEM(t)); err != nil {
		t.Fatal(err)
	}
	savePartialAuditConfig(t, cfgPath, &cfg)

	var dialed []string
	g.ExtraPlugins = func(reg *core.Registry) error {
		col, _ := reg.Collector("ssh")
		sshCol, ok := col.(*collectors.SSHCollector)
		if !ok {
			return fmt.Errorf("ssh collector is %T", col)
		}
		sshCol.DialContext = func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			return nil, errors.New("connect: connection refused")
		}
		return nil
	}

	rep, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true})
	requirePartial(t, rep, err)
	want := []core.SourceFailure{{Kind: core.SourceKindTarget, ID: "web-2", Collector: "ssh", Error: "collectors: dial ssh 192.0.2.30:22: connect: connection refused"}}
	if !reflect.DeepEqual(rep.FailedSources, want) {
		t.Fatalf("failed sources %+v", rep.FailedSources)
	}
	if !reflect.DeepEqual(dialed, []string{"192.0.2.30:22"}) {
		t.Fatalf("dialed %v", dialed)
	}
	hosts := findingsByHost(rep.Findings)
	if len(hosts["host-01"]) == 0 || len(hosts["web-2"]) != 0 {
		t.Fatalf("findings per host: host-01 %d, web-2 %d", len(hosts["host-01"]), len(hosts["web-2"]))
	}
	stored := 0
	for _, f := range storedFindings(t, cfg.Storage.DBPath) {
		if f.Asset.Host == "host-01" {
			stored++
		}
	}
	if stored != len(hosts["host-01"]) {
		t.Fatalf("stored %d host-01 findings, report has %d", stored, len(hosts["host-01"]))
	}
	if line := " Source failed · target web-2 · collectors: dial ssh 192.0.2.30:22: connect: connection refused\n"; !strings.Contains(out.String(), line) {
		t.Fatalf("summary misses %q:\n%s", line, out.String())
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"failed_sources":[{"kind":"target","id":"web-2","collector":"ssh","error":"collectors: dial ssh 192.0.2.30:22: connect: connection refused"}]`)) {
		t.Fatalf("report JSON misses failed_sources: %s", raw)
	}

	// A key missing from the Vault is a configuration error and still aborts the audit.
	if err := vault.Delete("web2_ro"); err != nil {
		t.Fatal(err)
	}
	rep, err = RunAudit(context.Background(), g, AuditOptions{NoNotify: true, Quiet: true})
	var partial *PartialAuditError
	if !errors.Is(err, security.ErrSecretNotFound) || errors.As(err, &partial) || rep != nil {
		t.Fatalf("missing Vault key: report %v, err %v", rep != nil, err)
	}
}

func TestRunAuditContinuesPastFailedGlobalSource(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "upstream unavailable", http.StatusInternalServerError)
	}))
	defer srv.Close()

	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	cfg.Cloudflare.Enabled = true
	cfg.Cloudflare.APIBaseURL = srv.URL
	cfg.Cloudflare.ReadOnlyTokenVaultRef = "cf_ro"
	var out bytes.Buffer
	g := partialAuditGlobals(cfgPath, &out)
	g.HTTPClient = srv.Client()
	vault, err := OpenVaultIfNeeded(g, &cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.Set("cf_ro", "cf-partial-audit-test-value"); err != nil {
		t.Fatal(err)
	}
	savePartialAuditConfig(t, cfgPath, &cfg)

	rep, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true})
	requirePartial(t, rep, err)
	want := []core.SourceFailure{{Kind: core.SourceKindCloudflare, ID: "cloudflare", Collector: cloudflare.CollectorID, Error: "cloudflare: unexpected HTTP 500 on /zones?status=active&per_page=50&page=1"}}
	if !reflect.DeepEqual(rep.FailedSources, want) || hits.Load() == 0 {
		t.Fatalf("failed sources %+v (hits %d)", rep.FailedSources, hits.Load())
	}
	if len(findingsByHost(rep.Findings)["host-01"]) == 0 {
		t.Fatal("target findings missing from a round with a failed global source")
	}
	if line := " Source failed · cloudflare · cloudflare: unexpected HTTP 500 on /zones?status=active&per_page=50&page=1\n"; !strings.Contains(out.String(), line) {
		t.Fatalf("summary misses %q:\n%s", line, out.String())
	}
	if strings.Contains(out.String(), "cf-partial-audit-test-value") || strings.Contains(err.Error(), "cf-partial-audit-test-value") {
		t.Fatal("output carries the Vault value")
	}
}

func TestRunAuditKeepsFindingsOfFailedTarget(t *testing.T) {
	host01, host02 := demoFixtureTarget(t, "host-01"), demoFixtureTarget(t, "host-02")
	cfgPath, cfg := newPartialAuditConfig(t, host01, host02)
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, io.Discard)

	rep1, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true, Quiet: true})
	if err != nil {
		t.Fatalf("round 1: %v", err)
	}
	if len(rep1.FailedSources) != 0 {
		t.Fatalf("round 1 failed sources: %+v", rep1.FailedSources)
	}
	round1 := findingsByHost(rep1.Findings)
	if len(round1["host-01"]) == 0 || len(round1["host-02"]) == 0 {
		t.Fatalf("round 1 findings: host-01 %d, host-02 %d", len(round1["host-01"]), len(round1["host-02"]))
	}

	// Round 2: host-02 cannot be collected; host-01 is collected and now clean.
	clean := t.TempDir()
	if err := os.WriteFile(filepath.Join(clean, "host_snapshot.json"), []byte(`{"os":{"id":"ubuntu"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Targets[0].FixturePath = clean
	cfg.Targets[1].FixturePath = filepath.Join(t.TempDir(), "missing")
	savePartialAuditConfig(t, cfgPath, &cfg)
	rep2, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true, Quiet: true})
	requirePartial(t, rep2, err)
	if len(rep2.FailedSources) != 1 || rep2.FailedSources[0].ID != "host-02" || rep2.FailedSources[0].Collector != "fixture" ||
		!strings.HasPrefix(rep2.FailedSources[0].Error, "collectors: stat fixture_path ") {
		t.Fatalf("round 2 failed sources: %+v", rep2.FailedSources)
	}
	round2 := findingsByHost(rep2.Findings)
	if len(round2["host-02"]) != 0 {
		t.Fatalf("round 2 observed %d findings of the failed target", len(round2["host-02"]))
	}
	observed := make(map[string]bool)
	for _, f := range rep2.Findings {
		observed[f.Fingerprint] = true
	}

	stored := storedFindings(t, cfg.Storage.DBPath)
	for _, f := range round1["host-02"] {
		got := stored[f.Fingerprint]
		if got.Status != f.Status || !got.Status.IsActive() {
			t.Errorf("failed target finding %s %s: status %s, was %s", f.RuleID, f.ShortID(), got.Status, f.Status)
		}
	}
	fixed := 0
	for _, f := range round1["host-01"] {
		if observed[f.Fingerprint] {
			continue
		}
		if got := stored[f.Fingerprint].Status; got != core.StatusFixed {
			t.Errorf("collected host finding %s %s: status %s, want fixed", f.RuleID, f.ShortID(), got)
		}
		fixed++
	}
	if fixed == 0 {
		t.Fatal("no host-01 finding resolved in round 2")
	}
}

func TestRunAuditKeepsFindingsOfFailedADDomain(t *testing.T) {
	g, _ := setupADConfig(t, adDomain("corp"), adDomain("lab"))
	corpDown := false
	stubADDial(t, func(d core.ADDomainConfig, _ string) (ad.Session, ad.ConnInfo, error) {
		if d.ID == "corp" && corpDown {
			return nil, ad.ConnInfo{}, &ad.StageError{Stage: ad.StageConnect, Err: errors.New("i/o timeout")}
		}
		return &fakeADSession{}, ad.ConnInfo{TLSMode: "ldaps"}, nil
	})

	rep1, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true, Quiet: true})
	if err != nil {
		t.Fatalf("round 1: %v", err)
	}
	round1 := findingsByHost(rep1.Findings)
	if len(round1["ad:corp"]) == 0 || len(round1["ad:lab"]) == 0 {
		t.Fatalf("round 1 findings: corp %d, lab %d", len(round1["ad:corp"]), len(round1["ad:lab"]))
	}

	corpDown = true
	rep2, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true, Quiet: true})
	requirePartial(t, rep2, err)
	if len(rep2.FailedSources) != 1 || rep2.FailedSources[0].Kind != core.SourceKindAD || rep2.FailedSources[0].ID != "corp" ||
		rep2.FailedSources[0].Collector != ad.CollectorID || !strings.Contains(rep2.FailedSources[0].Error, "i/o timeout") {
		t.Fatalf("round 2 failed sources: %+v", rep2.FailedSources)
	}
	round2 := findingsByHost(rep2.Findings)
	if len(round2["ad:corp"]) != 0 || len(round2["ad:lab"]) != len(round1["ad:lab"]) {
		t.Fatalf("round 2 findings: corp %d, lab %d", len(round2["ad:corp"]), len(round2["ad:lab"]))
	}
	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		t.Fatal(err)
	}
	stored := storedFindings(t, cfg.Storage.DBPath)
	for _, f := range round1["ad:corp"] {
		if got := stored[f.Fingerprint].Status; got != f.Status {
			t.Errorf("failed domain finding %s: status %s, was %s", f.RuleID, got, f.Status)
		}
	}
}

func TestServeOnceReportsFailedSource(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"),
		core.TargetConfig{ID: "host-02", Type: core.TargetTypeFixture, FixturePath: filepath.Join(t.TempDir(), "missing")})
	cfg.Serve.ListenAddr = "127.0.0.1:0"
	savePartialAuditConfig(t, cfgPath, &cfg)
	var out bytes.Buffer
	g := partialAuditGlobals(cfgPath, &out)

	err := RunServe(context.Background(), g, ServeOptions{ListenAddr: "127.0.0.1:0", Once: true})
	var partial *PartialAuditError
	if !errors.As(err, &partial) || len(partial.Failed) != 1 || partial.Failed[0].Label() != "target host-02" {
		t.Fatalf("serve --once: %v", err)
	}
	if text := out.String(); strings.Contains(text, "serve cycle complete") || !strings.Contains(text, " Source failed · target host-02 · collectors: stat fixture_path ") {
		t.Fatalf("serve --once output:\n%s", text)
	}
	hosts := map[string]int{}
	for _, f := range storedFindings(t, cfg.Storage.DBPath) {
		hosts[f.Asset.Host]++
	}
	if hosts["host-01"] == 0 {
		t.Fatalf("serve --once stored no findings for the collected target: %v", hosts)
	}
}

func TestServeLogsFailedSourcesAndKeepsServing(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"),
		core.TargetConfig{ID: "host-02", Type: core.TargetTypeFixture, FixturePath: filepath.Join(t.TempDir(), "missing")})
	cfg.Serve.ListenAddr = "127.0.0.1:0"
	savePartialAuditConfig(t, cfgPath, &cfg)
	out := &syncOutput{}
	g := partialAuditGlobals(cfgPath, out)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- RunServe(ctx, g, ServeOptions{ListenAddr: "127.0.0.1:0", Interval: "20ms"}) }()

	const line = " KYUU serve · source failed · target host-02 · collectors: stat fixture_path "
	deadline := time.After(30 * time.Second)
	for strings.Count(out.String(), line) < 2 {
		select {
		case err := <-errCh:
			t.Fatalf("serve stopped: %v\n%s", err, out.String())
		case <-deadline:
			t.Fatalf("serve log misses two %q lines:\n%s", line, out.String())
		case <-time.After(20 * time.Millisecond):
		}
	}
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("serve shutdown: %v", err)
	}
	if strings.Contains(out.String(), "audit failed") {
		t.Fatalf("partial round logged as a failed audit:\n%s", out.String())
	}
}

func TestPartialAuditErrorNamesTenSources(t *testing.T) {
	partial := &PartialAuditError{Task: "ci"}
	for i := range 12 {
		partial.Failed = append(partial.Failed, core.NewSourceFailure(core.SourceKindPath, fmt.Sprintf("f%d.env", i), "", errors.New("permission denied")))
	}
	msg := partial.Error()
	if !strings.HasPrefix(msg, "app: ci incomplete: path f0.env: permission denied; ") || !strings.HasSuffix(msg, "path f9.env: permission denied; 2 more") {
		t.Errorf("error %q, want ten paths and the number of the others", msg)
	}
}

func TestServeAuditErrorLines(t *testing.T) {
	partial := &PartialAuditError{Failed: []core.SourceFailure{
		core.NewSourceFailure(core.SourceKindTarget, "web-2", "ssh", errors.New("dial ssh 192.0.2.30:22:\nconnect: connection refused")),
		core.NewSourceFailure(core.SourceKindCloud, "aws-prod", "cloud.aws", errors.New(`Get "https://ec2.example.com/?Action=DescribeInstances&X-Amz-Signature=0f3a": EOF`)),
	}}
	got := serveAuditErrorLines(fmt.Errorf("serve: %w", partial))
	want := []string{
		" KYUU serve · source failed · target web-2 · dial ssh 192.0.2.30:22: connect: connection refused",
		` KYUU serve · source failed · cloud aws-prod · Get "https://ec2.example.com/": EOF`,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("lines:\n%q\nwant:\n%q", got, want)
	}
	if got := serveAuditErrorLines(errors.New("core: open store:\n\x1b[31mlocked")); !reflect.DeepEqual(got, []string{" KYUU serve · audit failed · core: open store: [31mlocked"}) {
		t.Fatalf("audit error line: %q", got)
	}
}
