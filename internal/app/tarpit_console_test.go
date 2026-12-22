package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/tarpit"
)

func boolPtr(v bool) *bool { return &v }

func digestHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// startTarpit runs the tarpit on loopback and returns its address and a stop function that returns the output.
func startTarpit(t *testing.T, g GlobalOptions, opts TarpitOptions) (addr string, stop func() string) {
	t.Helper()
	var out bytes.Buffer
	g.Stdout, g.NoLLM = &out, true
	opts.ListenAddr, opts.AllowUnisolatedDevTest = "127.0.0.1:0", true
	ready, done := make(chan string, 1), make(chan error, 1)
	opts.ReadyCh = ready
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { done <- RunTarpit(ctx, g, opts) }()
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatalf("RunTarpit: %v", err)
	}
	return addr, func() string {
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("RunTarpit: %v", err)
		}
		return out.String()
	}
}

func get(t *testing.T, target string) string {
	t.Helper()
	resp, err := http.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestTarpitSeedIsPerDeployment(t *testing.T) {
	g := GlobalOptions{ConfigPath: DefaultConfigPath}
	db := filepath.Join(t.TempDir(), "tarpit.db")
	addr, stop := startTarpit(t, g, TarpitOptions{DBPath: db})
	first := get(t, "http://"+addr+"/.env")
	if out := stop(); !strings.Contains(out, db+".seed (created)") || !strings.Contains(out, "routes /admin ") {
		t.Errorf("startup output: %s", out)
	}
	addr, stop = startTarpit(t, g, TarpitOptions{DBPath: db})
	if again := get(t, "http://"+addr+"/.env"); again != first {
		t.Error("a restart with the same database changed the answers")
	}
	stop()

	var other [2]string
	for i := range other {
		addr, stop = startTarpit(t, g, TarpitOptions{})
		other[i] = get(t, "http://"+addr+"/.env")
		if out := stop(); strings.Count(out, "seed random for this process") != 1 {
			t.Errorf("startup output without a database: %s", out)
		}
	}
	if other[0] == first || other[0] == other[1] {
		t.Error("deployments without a database share a seed")
	}
}

func TestTarpitFakeConsoleSettings(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "kyuu.yaml")
	if err := os.WriteFile(cfgPath, []byte("tarpit:\n  fake_console:\n    enabled: true\n    accept: [decoy_credentials]\n    decoy_credentials_file: hashes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "hashes"), []byte(strings.Repeat("ab", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g := GlobalOptions{ConfigPath: cfgPath}
	cfg, hashes, err := resolveTarpitFakeConsole(g, TarpitFakeConsoleOptions{})
	if err != nil || !cfg.Enabled || len(hashes) != 1 {
		t.Fatalf("from file: %+v %v %v", cfg, hashes, err)
	}

	t.Setenv("KYUU_TARPIT_FAKE_CONSOLE_ACCEPT", "weak_passwords")
	if cfg, _, err = resolveTarpitFakeConsole(g, TarpitFakeConsoleOptions{}); err != nil || strings.Join(cfg.Accept, ",") != "weak_passwords" {
		t.Errorf("environment does not override the file: %+v %v", cfg, err)
	}
	if cfg, _, err = resolveTarpitFakeConsole(g, TarpitFakeConsoleOptions{Accept: "weak_passwords, decoy_credentials"}); err != nil || len(cfg.Accept) != 2 {
		t.Errorf("flag does not override the environment: %+v %v", cfg, err)
	}
	if cfg, _, err = resolveTarpitFakeConsole(g, TarpitFakeConsoleOptions{Enabled: boolPtr(false)}); err != nil || cfg.Enabled {
		t.Errorf("--fake-console=false: %+v %v", cfg, err)
	}
	t.Setenv("KYUU_TARPIT_FAKE_CONSOLE", "maybe")
	if _, _, err = resolveTarpitFakeConsole(g, TarpitFakeConsoleOptions{}); err == nil || !strings.Contains(err.Error(), "KYUU_TARPIT_FAKE_CONSOLE") {
		t.Errorf("invalid environment value: %v", err)
	}
	t.Setenv("KYUU_TARPIT_FAKE_CONSOLE", "")
	t.Setenv("KYUU_TARPIT_FAKE_CONSOLE_ACCEPT", "")

	none := GlobalOptions{ConfigPath: DefaultConfigPath}
	run := func(opts TarpitOptions) error {
		opts.ListenAddr, opts.AllowUnisolatedDevTest = "127.0.0.1:0", true
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return RunTarpit(ctx, none, opts)
	}
	db := filepath.Join(dir, "refused.db")
	if err := run(TarpitOptions{DBPath: db, FakeConsole: TarpitFakeConsoleOptions{Enabled: boolPtr(true)}}); err == nil || !strings.Contains(err.Error(), "tarpit.fake_console.accept") {
		t.Errorf("enabled without accept: %v", err)
	}
	if _, err := os.Stat(db); !os.IsNotExist(err) {
		t.Error("refused start created the database")
	}
	if err := run(TarpitOptions{FakeConsole: TarpitFakeConsoleOptions{Enabled: boolPtr(true), Accept: "weak_passwords"}}); err == nil || !strings.Contains(err.Error(), "--db") {
		t.Errorf("enabled without a database: %v", err)
	}
	// Isolation is checked before the seed file is written.
	if err := RunTarpit(context.Background(), none, TarpitOptions{ListenAddr: "127.0.0.1:0", DBPath: db}); err == nil {
		t.Fatal("unisolated start accepted")
	}
	if _, err := os.Stat(db + ".seed"); !os.IsNotExist(err) {
		t.Error("unisolated start created the seed file")
	}
}

func TestTarpitDecoyHashesToTrace(t *testing.T) {
	dir := t.TempDir()
	const secret = "example-issued-value-5521"
	cfg := core.DefaultConfig()
	cfg.ApplyDefaults()
	cfg.Storage.DBPath = filepath.Join(dir, "kyuu.db")
	cfgPath := filepath.Join(dir, "kyuu.yaml")
	if err := core.SaveConfig(cfgPath, &cfg); err != nil {
		t.Fatal(err)
	}
	g := GlobalOptions{ConfigPath: cfgPath}
	hashFile := filepath.Join(dir, "hashes")
	if _, err := RunTarpitDecoyHashes(context.Background(), g, hashFile); err == nil {
		t.Error("export without decoys succeeded")
	}
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	trap := core.IssuedTrap{ID: "trap-1", TokenID: "tok-1", PluginID: "p", Tier: core.TrapTierInternal, TargetID: "t", Host: "h", Location: "/l", Active: true, CreatedAt: time.Now().UTC(),
		Metadata: map[string]string{"credential_sha256s": "http:" + digestHex(secret) + ",openai:" + digestHex("example-second"), "credential_sha256": digestHex(secret)}}
	if err := st.SaveTrap(context.Background(), trap); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	n, err := RunTarpitDecoyHashes(context.Background(), g, hashFile)
	raw, _ := os.ReadFile(hashFile)
	if err != nil || n != 2 || !strings.Contains(string(raw), digestHex(secret)) || strings.Contains(string(raw), secret) {
		t.Fatalf("export: %d %v %s", n, err, raw)
	}

	db := filepath.Join(dir, "tarpit.db")
	addr, stop := startTarpit(t, GlobalOptions{ConfigPath: DefaultConfigPath}, TarpitOptions{DBPath: db, FakeConsole: TarpitFakeConsoleOptions{
		Enabled: boolPtr(true), Accept: core.TarpitAcceptDecoyCredentials, DecoyCredentialsFile: hashFile}})
	page := get(t, "http://"+addr+"/admin")
	route := regexp.MustCompile(`action="([^"]+)"`).FindStringSubmatch(page)[1]
	resp, err := http.Post("http://"+addr+route, "application/json", strings.NewReader(`{"username":"someone","password":"`+secret+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	base := regexp.MustCompile(`"(/[^"]+)"`).FindStringSubmatch(string(body))
	if resp.StatusCode != http.StatusOK || len(resp.Cookies()) != 1 || base == nil {
		t.Fatalf("decoy sign-in: %d %s", resp.StatusCode, body)
	}
	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+base[1], nil)
	req.AddCookie(resp.Cookies()[0])
	fetch := func() string {
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Body.Close() }()
		b, _ := io.ReadAll(r.Body)
		return string(b)
	}
	links := regexp.MustCompile(`href="(`+base[1]+`/[a-z-]+)"`).FindAllStringSubmatch(fetch(), -1)
	if len(links) < 3 {
		t.Fatal("console overview has no section links")
	}
	req.URL.Path = links[0][1]
	leaked := filepath.Join(dir, "leaked.html")
	if err := os.WriteFile(leaked, []byte(fetch()), 0o600); err != nil {
		t.Fatal(err)
	}
	stop()

	res, err := RunTarpitTrace(context.Background(), g, TarpitTraceOptions{File: leaked, DBPath: db})
	if err != nil || !res.Matched || len(res.Sessions) != 1 || res.Sessions[0].Telemetry == nil {
		t.Fatalf("trace: %+v %v", res, err)
	}
	if act := res.Sessions[0].Telemetry; act.SignedIn.IsZero() || len(act.Reads) != 1 || act.SourceIPs[0] != "127.0.0.1" {
		t.Errorf("activity: %+v", act)
	}
	var out bytes.Buffer
	PrintTarpitTrace(&out, res)
	for _, want := range []string{"Session " + res.Sessions[0].Session, "Source", "127.0.0.1", "more"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("text output lacks %q:\n%s", want, out.String())
		}
	}
	if b, err := json.Marshal(res); err != nil || strings.Contains(string(b), secret) {
		t.Errorf("JSON output: %v", err)
	}

	// Offline from the seed alone, and with text that holds nothing.
	value := res.Sessions[0].Matches[0].Value
	t.Setenv("KYUU_TARPIT_DB_PATH", "")
	only, err := RunTarpitTrace(context.Background(), g, TarpitTraceOptions{Text: "mail " + value + "@example.com", SeedFile: db + ".seed"})
	if err != nil || !only.Matched || only.Sessions[0].Telemetry != nil || !strings.HasPrefix(only.Sessions[0].TelemetryState, "Not assessed") {
		t.Errorf("seed only: %+v %v", only, err)
	}
	if none, err := RunTarpitTrace(context.Background(), g, TarpitTraceOptions{Text: "ordinary text", DBPath: db}); err != nil || none.Matched {
		t.Errorf("ordinary text: %+v %v", none, err)
	}
	if _, err := RunTarpitTrace(context.Background(), g, TarpitTraceOptions{Text: "x"}); err == nil {
		t.Error("trace without a seed accepted")
	}
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, make([]byte, tarpit.MaxTraceInput+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RunTarpitTrace(context.Background(), g, TarpitTraceOptions{File: big, DBPath: db}); err == nil {
		t.Error("oversized input accepted")
	}
}
