package dashboard_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/board"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/security"
)

func TestHomeRecordRanksExclusionsAndPrivacy(t *testing.T) {
	ctx := context.Background()
	st := openEmptyStore(t)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	day1 := now.Add(-120 * 24 * time.Hour)

	appCfg := &core.Config{
		Targets: []core.TargetConfig{{ID: "web-secret-host", Host: "192.0.2.50"}},
		Enforcement: core.EnforcementConfig{
			AllowCIDRs: []string{"192.0.2.10/32"},
		},
		AutoDefense: core.AutoDefenseConfig{
			IgnoreCIDRs: []string{"192.0.2.20/32"},
		},
	}
	cfg := dashboard.Config{Store: st, AppConfig: appCfg, Now: func() time.Time { return now }}

	// Empty store -> rank 0, non-null record.
	home := getHome(t, cfg)
	if home.Record == nil || *home.Record != (dashboard.HomeRecord{}) {
		t.Fatalf("empty record = %+v", home.Record)
	}

	// Sample data and locked vault must return null record.
	if r := getHome(t, dashboard.Config{Store: st, Sample: true, Now: cfg.Now}).Record; r != nil {
		t.Fatalf("sample record = %+v, want nil", r)
	}
	if r := getHome(t, dashboard.Config{Store: st, Locked: func() bool { return true }, Now: cfg.Now}).Record; r != nil {
		t.Fatalf("locked record = %+v, want nil", r)
	}

	// Decoy + attacker before any server audit still has rank 0 (ranks need all below them).
	trap := core.IssuedTrap{
		ID: "t-int", TokenID: "tok-int", PluginID: "fake_env", Tier: core.TrapTierInternal,
		TargetID: "web-secret-host", Host: "web-secret-host", Location: "/srv/.env", Active: true, CreatedAt: day1,
	}
	if err := st.SaveTrap(ctx, trap); err != nil {
		t.Fatal(err)
	}
	if err := st.SeeOwner(ctx, core.Owner{Address: "192.0.2.30", How: core.OwnerByKey, LastSeen: now}); err != nil {
		t.Fatal(err)
	}
	for _, ev := range []core.TrapTriggerEvent{
		{ID: "e1", TrapID: trap.ID, TokenID: trap.TokenID, Tier: core.TrapTierInternal, Kind: core.TrapEventIntrusion, SourceIP: "198.51.100.77", TriggeredAt: day1},
		{ID: "e2", TrapID: trap.ID, TokenID: trap.TokenID, Tier: core.TrapTierInternal, Kind: core.TrapEventIntrusion, SourceIP: "198.51.100.77", TriggeredAt: now.Add(-time.Hour)},
		// Same IPv6 /64 counts as one attacker.
		{ID: "e3", TrapID: trap.ID, TokenID: trap.TokenID, Tier: core.TrapTierExternal, Kind: core.TrapEventRecon, SourceIP: "2001:db8:1::1", TriggeredAt: now.Add(-2 * time.Hour)},
		{ID: "e4", TrapID: trap.ID, TokenID: trap.TokenID, Tier: core.TrapTierExternal, Kind: core.TrapEventRecon, SourceIP: "2001:db8:1::2", TriggeredAt: now.Add(-time.Hour)},
		// Excluded: owner, allow_cidrs, ignore_cidrs, own target IP, self-test, public scanner.
		{ID: "e-own", TrapID: trap.ID, TokenID: trap.TokenID, Tier: core.TrapTierInternal, Kind: core.TrapEventIntrusion, SourceIP: "192.0.2.30", TriggeredAt: now.Add(-time.Hour)},
		{ID: "e-allow", TrapID: trap.ID, TokenID: trap.TokenID, Tier: core.TrapTierInternal, Kind: core.TrapEventIntrusion, SourceIP: "192.0.2.10", TriggeredAt: now.Add(-time.Hour)},
		{ID: "e-ignore", TrapID: trap.ID, TokenID: trap.TokenID, Tier: core.TrapTierInternal, Kind: core.TrapEventIntrusion, SourceIP: "192.0.2.20", TriggeredAt: now.Add(-time.Hour)},
		{ID: "e-target", TrapID: trap.ID, TokenID: trap.TokenID, Tier: core.TrapTierInternal, Kind: core.TrapEventIntrusion, SourceIP: "192.0.2.50", TriggeredAt: now.Add(-time.Hour)},
		{ID: "e-st", TrapID: trap.ID, TokenID: trap.TokenID, Tier: core.TrapTierInternal, Kind: core.TrapEventSelfTest, SelfTest: true, SourceIP: "203.0.113.1", TriggeredAt: now.Add(-time.Hour)},
		{ID: "e-pub", TrapID: trap.ID, TokenID: trap.TokenID, Tier: core.TrapTierInternal, Kind: core.TrapEventPublicLeak, PublicScanner: true, SourceIP: "203.0.113.2", TriggeredAt: now.Add(-time.Hour)},
	} {
		if err := st.RecordTrapEvent(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	home = getHome(t, cfg)
	if home.Record.Rank != 0 || home.Record.Decoys != 1 || home.Record.Caught != 2 {
		t.Fatalf("before audit: record = %+v, want rank=0 decoys=1 caught=2", home.Record)
	}

	// Step 1: audit reads own server -> rank 1.
	if _, err := st.UpsertFact(ctx, core.Fact{
		TargetID: "web-secret-host", Collector: "ssh", Kind: "host.meta", Key: "meta",
		CollectedAt: day1, Data: map[string]any{"hostname": "web-secret-host", "os_id": "ubuntu"},
	}); err != nil {
		t.Fatal(err)
	}
	if r := getHome(t, cfg).Record; r.Rank != 1 {
		t.Fatalf("after audit: rank = %d, want 1", r.Rank)
	}

	// Step 2: fix a problem -> rank jumps to 4 because decoy and caught attacker already exist.
	f := core.Finding{
		RuleID: "zt02.public_database", Module: "zt", Title: "open port", Severity: core.RiskHigh,
		Asset:  core.Asset{ID: "web-secret-host:6379", Host: "web-secret-host", Scope: core.AssetScopeHost},
		Status: core.StatusFixed, FirstSeenAt: day1, LastSeenAt: day1,
	}
	f.EnsureFingerprint("6379")
	if _, err := st.UpsertScanFindings(ctx, []core.Finding{f}, day1); err != nil {
		t.Fatal(err)
	}
	if err := st.TransitionFindingStatus(ctx, f.Fingerprint, core.StatusFixed, nil); err != nil {
		t.Fatal(err)
	}
	if r := getHome(t, cfg).Record; r.Rank != 4 || r.Fixed != 1 {
		t.Fatalf("after fix: record = %+v, want rank=4 fixed=1", r)
	}

	// Step 5: only sent / by_hand reports count, never ready, refused or sending.
	for _, stStatus := range []core.AbuseStatus{core.AbuseReady, core.AbuseRefused, core.AbuseSending, core.AbuseSent, core.AbuseByHand} {
		rep := core.AbuseReport{
			Status: stStatus, Network: "ExampleNet", CreatedAt: now, SentAt: now,
			Sources: []core.AbuseSource{{Address: "198.51.100.77", Count: 5}},
		}
		if err := st.AddAbuseReport(ctx, &rep, func(*core.AbuseReport) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	home = getHome(t, cfg)
	if home.Record.Rank != 5 || home.Record.Reported != 2 || home.Record.Since != day1.Format("2006-01-02") {
		t.Fatalf("after reports: record = %+v", home.Record)
	}

	// Numbers must not fall when old facts, fixed findings and trap events are pruned.
	if _, err := st.PruneRetention(ctx, 90, now); err != nil {
		t.Fatal(err)
	}
	afterPrune := getHome(t, cfg).Record
	if afterPrune.Rank != 5 || afterPrune.Fixed != 1 || afterPrune.Caught != 2 || afterPrune.Reported != 2 || afterPrune.Since != day1.Format("2006-01-02") {
		t.Fatalf("after prune: record = %+v, want rank=5 fixed=1 caught=2 reported=2", afterPrune)
	}

	// Record JSON must hold no host name and no address.
	recJSON, err := json.Marshal(afterPrune)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"web-secret-host", "192.0.2", "198.51.100", "2001:db8", "203.0.113"} {
		if strings.Contains(string(recJSON), secret) {
			t.Errorf("record JSON leaked %q: %s", secret, recJSON)
		}
	}
}

func TestBoardGETAndPOST(t *testing.T) {
	var hits atomic.Int32
	var status atomic.Int32
	var body atomic.Value
	status.Store(http.StatusNotFound)
	body.Store(`not found`)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(int(status.Load()))
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	defer upstream.Close()

	st, _, _ := seedTestStore(t)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	ledger, err := security.OpenLedger(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	interactiveSrv, err := dashboard.NewServer(dashboard.Config{
		Store:             st,
		Ledger:            ledger,
		Now:               clock,
		EnableInteractive: true,
		Console:           &stubConsoleController{},
		BoardURL:          upstream.URL,
	})
	if err != nil {
		t.Fatal(err)
	}

	// No outbound request leaves the computer before /api/v1/board is asked for.
	homeRec := httptest.NewRecorder()
	interactiveSrv.ServeHTTP(homeRec, newLoopbackRequest(http.MethodGet, "/api/v1/home"))
	if hits.Load() != 0 {
		t.Fatalf("upstream fetched %d times before GET /api/v1/board", hits.Load())
	}

	// 404 -> {"open":false,"rows":[]}, cached for an hour.
	rec := httptest.NewRecorder()
	interactiveSrv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/board"))
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"open":false,"rows":[]}` {
		t.Fatalf("404 board = %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	interactiveSrv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/board"))
	if hits.Load() != 1 {
		t.Fatalf("upstream hits = %d, want 1 (cached)", hits.Load())
	}

	// Advance past 1 hour and serve a valid board with one hostile row mixed in.
	now = now.Add(61 * time.Minute)
	status.Store(http.StatusOK)
	body.Store(`{"updated":"2026-12-26","salt":"secret","rows":[{"id":"h1","name":"192.0.2.1","caught":99,"reported":99},{"id":"h2","name":"Bob","caught":2,"reported":1},{"id":"h3","name":"Ada","caught":4,"reported":1}]}`)
	rec = httptest.NewRecorder()
	interactiveSrv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/board"))
	if rec.Code != http.StatusOK {
		t.Fatalf("open board = %d %s", rec.Code, rec.Body.String())
	}
	var gotBoard dashboard.BoardResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &gotBoard); err != nil {
		t.Fatal(err)
	}
	if !gotBoard.Open || gotBoard.Updated != "2026-12-26" || len(gotBoard.Rows) != 2 || gotBoard.Rows[0].Name != "Ada" || gotBoard.Rows[1].Name != "Bob" {
		t.Fatalf("board = %+v", gotBoard)
	}
	if strings.Contains(rec.Body.String(), "secret") || strings.Contains(rec.Body.String(), "h2") {
		t.Fatalf("board response leaked internal fields: %s", rec.Body.String())
	}

	// File larger than 256 KiB is rejected.
	now = now.Add(61 * time.Minute)
	body.Store(strings.Repeat(" ", 256<<10+1))
	rec = httptest.NewRecorder()
	interactiveSrv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/board"))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("oversized board = %d, want 502", rec.Code)
	}

	// POST ignores numbers sent from the page and takes real numbers from the store (seedTestStore has 3 caught, 0 reported).
	beforeLedger, _ := ledger.List()
	rec = httptest.NewRecorder()
	interactiveSrv.ServeHTTP(rec, postConsole("/api/v1/board", `{"name":"Ada","caught":999999,"reported":999999}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/board = %d %s", rec.Code, rec.Body.String())
	}
	var postResp struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &postResp); err != nil {
		t.Fatal(err)
	}
	parsedURL, err := url.Parse(postResp.URL)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	entry, err := board.ParseIssue(parsedURL.Query().Get("body"))
	if err != nil {
		t.Fatalf("ParseIssue: %v", err)
	}
	if entry != (board.Entry{Name: "Ada", Caught: 3, Reported: 0}) {
		t.Fatalf("POST entry = %+v, want {Name:Ada Caught:3 Reported:0}", entry)
	}
	// POST writes to no store or ledger.
	if afterLedger, _ := ledger.List(); len(afterLedger) != len(beforeLedger) {
		t.Fatalf("POST /api/v1/board wrote to ledger: before=%d after=%d", len(beforeLedger), len(afterLedger))
	}

	// Bad name returns code "bad_name".
	rec = httptest.NewRecorder()
	interactiveSrv.ServeHTTP(rec, postConsole("/api/v1/board", `{"name":"192.0.2.1"}`))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"bad_name"`) {
		t.Fatalf("bad name = %d %s", rec.Code, rec.Body.String())
	}

	// Guards: cross-origin rejected, non-local rejected, read-only rejected, sample rejected.
	cross := postConsole("/api/v1/board", `{"name":"Ada"}`)
	cross.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	interactiveSrv.ServeHTTP(rec, cross)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST = %d, want 403", rec.Code)
	}

	remoteSrv, err := dashboard.NewServer(dashboard.Config{
		Store: st, Ledger: ledger, AuthToken: "test-token", EnableInteractive: true, Console: &stubConsoleController{},
	})
	if err != nil {
		t.Fatal(err)
	}
	remote := httptest.NewRequest(http.MethodPost, "http://198.51.100.5:8787/api/v1/board", strings.NewReader(`{"name":"Ada"}`))
	remote.RemoteAddr = "198.51.100.9:4444"
	remote.Header.Set("Authorization", "Bearer test-token")
	remote.Header.Set("Content-Type", "application/json")
	remote.Header.Set("Origin", "http://198.51.100.5:8787")
	rec = httptest.NewRecorder()
	remoteSrv.ServeHTTP(rec, remote)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("remote POST = %d, want 403", rec.Code)
	}

	roSrv, err := dashboard.NewServer(dashboard.Config{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	roSrv.ServeHTTP(rec, postConsole("/api/v1/board", `{"name":"Ada"}`))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("read-only POST = %d, want 405", rec.Code)
	}

	sampleSrv, err := dashboard.NewServer(dashboard.Config{
		Store: st, Ledger: ledger, EnableInteractive: true, Console: &stubConsoleController{}, Sample: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	sampleSrv.ServeHTTP(rec, postConsole("/api/v1/board", `{"name":"Ada"}`))
	if rec.Code != http.StatusConflict {
		t.Fatalf("sample POST = %d, want 409", rec.Code)
	}
}
