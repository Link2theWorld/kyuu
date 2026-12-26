package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

type stubDashHostChannel struct {
	mu   sync.Mutex
	reqs []string
}

func (s *stubDashHostChannel) Name() string { return "stub-host" }

func (s *stubDashHostChannel) Available(targetID string) bool { return targetID == "host-01" }

func (s *stubDashHostChannel) Enforce(_ context.Context, targetID string, req containment.EnforceRequest) (containment.EnforceReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reqs = append(s.reqs, targetID+":"+string(req.Op))
	return containment.EnforceReceipt{
		Status:  "ok",
		Backend: "nftables",
		Op:      string(req.Op),
		ID:      req.ID,
	}, nil
}

func TestDashboardConsoleControllerEndToEnd(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "kyuu.db")
	ledgerPath := filepath.Join(tmp, "audit.ledger.jsonl")

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	ledger, err := security.OpenLedger(ledgerPath)
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}

	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	hostCh := &stubDashHostChannel{}
	cfg := &core.Config{
		Storage: core.StorageConfig{
			DBPath:     dbPath,
			LedgerPath: ledgerPath,
		},
		Enforcement: core.EnforcementConfig{
			Mode: core.EnforcementModeAuto,
			Rules: core.EnforcementRules{
				Ask: []string{"block_source"},
			},
		},
		Targets: []core.TargetConfig{
			{ID: "host-01", Type: core.TargetTypeSSH, Host: "198.51.100.10", SSHUser: "kyuu-ro", EnforceKeyVaultRef: "enf_key"},
		},
	}

	g := GlobalOptions{Now: func() time.Time { return now }}
	enfRT, err := newEnforcementRuntime(g, cfg, enforcementOptions{
		Ledger:   ledger,
		NoNotify: true,
		ReadOnly: true,
		Host:     hostCh,
	})
	if err != nil {
		t.Fatalf("newEnforcementRuntime: %v", err)
	}
	defer func() { _ = enfRT.Close() }()

	// Seed a pending enforcement action via Enforcer using a valid intrusion alert.
	alert := core.IntrusionAlert{
		ID:       "alert-dash-1",
		Severity: core.RiskIntrusion,
		Trap: core.IssuedTrap{
			ID:       "trap-1",
			TokenID:  "tok-1",
			PluginID: "fake_env",
			Tier:     core.TrapTierInternal,
			TargetID: "host-01",
			Host:     "host-01",
		},
		Event: core.TrapTriggerEvent{
			ID:          "ev-1",
			TrapID:      "trap-1",
			TokenID:     "tok-1",
			Tier:        core.TrapTierInternal,
			Kind:        core.TrapEventIntrusion,
			Host:        "host-01",
			SourceIP:    "203.0.113.88",
			TriggeredAt: now,
		},
		CreatedAt: now,
	}
	rep, err := enfRT.processIntrusion(ctx, alert)
	if err != nil {
		t.Fatalf("processIntrusion: %v", err)
	}
	if len(rep.Outcomes) == 0 {
		t.Fatalf("expected at least 1 pending outcome, got %+v", rep)
	}
	pendingID := rep.Outcomes[0].Record.ID

	var (
		evMu      sync.Mutex
		published []dashboard.StreamEvent
	)
	auditGate := make(chan struct{})
	ctrl := newDashboardConsoleController(dashboardConsoleConfig{
		ParentCtx:   ctx,
		Global:      g,
		Config:      cfg,
		Store:       st,
		Ledger:      ledger,
		EnforceRT:   enfRT,
		Interactive: true,
		Publish: func(ev dashboard.StreamEvent) {
			evMu.Lock()
			published = append(published, ev)
			evMu.Unlock()
		},
		RunAuditFn: func(_ context.Context, _ dashboard.MissionAuditRequest) (string, error) {
			<-auditGate
			return "Audit completed across 1 host", nil
		},
		RunDefendFn: func(_ context.Context, req dashboard.MissionDefendRequest) (string, error) {
			return "Defend dry-run complete for " + req.Target, nil
		},
	})
	defer ctrl.Close()

	// 1. Mount dashboard.Server with EnableInteractive=true and test HTTP round-trip!
	dashSrv, err := dashboard.NewServer(dashboard.Config{
		Store:             st,
		Ledger:            ledger,
		AppConfig:         cfg,
		Now:               g.Now,
		EnableInteractive: true,
		Console:           ctrl,
	})
	if err != nil {
		t.Fatalf("dashboard.NewServer: %v", err)
	}

	// GET /api/v1/defense sees pending action
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/api/v1/defense", nil)
	req.RemoteAddr = "127.0.0.1:50000"
	dashSrv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/defense status=%d body=%s", rec.Code, rec.Body.String())
	}
	var def dashboard.DefenseResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &def); err != nil {
		t.Fatalf("decode DefenseResponse: %v", err)
	}
	if !def.Capabilities.Interactive || def.PendingCount != 1 {
		t.Fatalf("unexpected defense snapshot: interactive=%t pending=%d", def.Capabilities.Interactive, def.PendingCount)
	}

	// POST approve -> becomes active!
	postLoopback := func(path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787"+path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:50000"
		r.Host = "127.0.0.1:8787"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Kyuu-Action", "1")
		r.Header.Set("Origin", "http://127.0.0.1:8787")
		rr := httptest.NewRecorder()
		dashSrv.ServeHTTP(rr, r)
		return rr
	}

	rr := postLoopback("/api/v1/enforcement/"+pendingID+"/approve", `{}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST approve status=%d body=%s", rr.Code, rr.Body.String())
	}
	var approvedView dashboard.EnforcementActionView
	if err := json.Unmarshal(rr.Body.Bytes(), &approvedView); err != nil {
		t.Fatalf("decode approvedView: %v", err)
	}
	if approvedView.Status != string(core.EnforcementActive) {
		t.Fatalf("expected active status after approve, got %q", approvedView.Status)
	}

	// POST rollback -> becomes rolled_back!
	rr = postLoopback("/api/v1/enforcement/"+pendingID+"/rollback", `{"reason":"mistake"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST rollback status=%d body=%s", rr.Code, rr.Body.String())
	}
	if undone, err := st.GetEnforcementRecord(ctx, pendingID); err != nil || undone.Ended != core.EndedMistake {
		t.Fatalf("the reason of the person is lost: %+v %v", undone, err)
	}

	// POST enforcement off -> observe mode, then on -> resumes
	rr = postLoopback("/api/v1/enforcement/off", `{}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST off status=%d body=%s", rr.Code, rr.Body.String())
	}
	rr = postLoopback("/api/v1/enforcement/on", `{}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST on status=%d body=%s", rr.Code, rr.Body.String())
	}

	// Live defend refused when dry_run=false and auto_defense is disabled!
	rr = postLoopback("/api/v1/missions/defend", `{"target":"host-01","dry_run":false}`)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("live defend without auto_defense enabled expected 400, got %d: %s", rr.Code, rr.Body.String())
	}

	// Safe dry-run defend accepted!
	rr = postLoopback("/api/v1/missions/defend", `{"target":"host-01"}`)
	if rr.Code != http.StatusAccepted {
		t.Fatalf("dry-run defend expected 202, got %d: %s", rr.Code, rr.Body.String())
	}

	// Concurrent audit mission limit enforced (2nd audit returns 409 while 1st is running)!
	rr = postLoopback("/api/v1/missions/audit", `{}`)
	if rr.Code != http.StatusAccepted {
		t.Fatalf("1st audit expected 202, got %d: %s", rr.Code, rr.Body.String())
	}
	rr = postLoopback("/api/v1/missions/audit", `{}`)
	if rr.Code != http.StatusConflict {
		t.Fatalf("2nd concurrent audit expected 409, got %d: %s", rr.Code, rr.Body.String())
	}
	close(auditGate)
	ctrl.Close()

	// Verify SSE events were published and ledger verifies cleanly!
	evMu.Lock()
	evCount := len(published)
	evMu.Unlock()
	if evCount < 2 {
		t.Fatalf("expected mission completion SSE events, got %d", evCount)
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("ledger.Verify failed: %v", err)
	}

	// Ensure AutoDefense snapshot mapping works when AutoDefenseService is attached.
	adSvc, err := NewAutoDefenseService(AutoDefenseServiceConfig{
		Global: g,
		Config: cfg,
		Store:  st,
		Ledger: ledger,
		Policy: anomaly.WakePolicy{
			Enabled:        true,
			Mode:           core.AutoDefenseModeDryRun,
			AllowWAFModify: true,
			MinSeverity:    core.RiskHigh,
			MinConfidence:  70,
		},
	})
	if err != nil {
		t.Fatalf("NewAutoDefenseService: %v", err)
	}
	defer func() { _ = adSvc.Stop(ctx) }()

	ctrlWithAD := newDashboardConsoleController(dashboardConsoleConfig{
		ParentCtx:   ctx,
		Global:      g,
		Config:      cfg,
		Store:       st,
		Ledger:      ledger,
		EnforceRT:   enfRT,
		AutoDefSvc:  adSvc,
		Interactive: true,
	})
	defer ctrlWithAD.Close()

	snap, err := ctrlWithAD.DefenseSnapshot(ctx)
	if err != nil {
		t.Fatalf("DefenseSnapshot: %v", err)
	}
	if !snap.AutoDefenseEnabled || snap.AutoDefense.Mode != core.AutoDefenseModeDryRun {
		t.Fatalf("unexpected AutoDefense snapshot: %+v", snap.AutoDefense)
	}
}

func TestRunServeDashboardTopologyDefenseAndInteractiveFlag(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "kyuu.db")
	ledgerPath := filepath.Join(tmp, "audit.ledger.jsonl")
	cfgPath := filepath.Join(tmp, "kyuu.yaml")

	cfgYAML := "storage:\n  db_path: " + dbPath + "\n  ledger_path: " + ledgerPath + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	g := GlobalOptions{ConfigPath: cfgPath, NoLLM: true}
	serveCtx, cancelServe := context.WithCancel(context.Background())
	defer cancelServe()

	dashReady := make(chan string, 1)
	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- RunServe(serveCtx, g, ServeOptions{
			ListenAddr:           "127.0.0.1:0",
			Dashboard:            true,
			DashboardInteractive: false, // default fail-closed
			DashboardReadyCh:     dashReady,
		})
	}()

	var dashAddr string
	select {
	case dashAddr = <-dashReady:
	case sErr := <-serveErrCh:
		t.Fatalf("RunServe exited early: %v", sErr)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for dashboard ready")
	}

	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	defer client.CloseIdleConnections()

	// 1. /api/v1/topology returns 200
	respTopo, err := client.Get("http://" + dashAddr + "/api/v1/topology")
	if err != nil {
		t.Fatalf("GET /api/v1/topology: %v", err)
	}
	_ = respTopo.Body.Close()
	if respTopo.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/topology status=%d", respTopo.StatusCode)
	}

	// 2. /api/v1/defense reports capabilities.interactive=false
	respDef, err := client.Get("http://" + dashAddr + "/api/v1/defense")
	if err != nil {
		t.Fatalf("GET /api/v1/defense: %v", err)
	}
	var def dashboard.DefenseResponse
	if err := json.NewDecoder(respDef.Body).Decode(&def); err != nil {
		_ = respDef.Body.Close()
		t.Fatalf("decode /api/v1/defense: %v", err)
	}
	_ = respDef.Body.Close()
	if def.Capabilities.Interactive {
		t.Fatal("default kyuu serve --dashboard must have interactive=false")
	}

	// 3. POST /api/v1/missions/audit MUST fail closed with 405
	reqPost, err := http.NewRequest(http.MethodPost, "http://"+dashAddr+"/api/v1/missions/audit", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	reqPost.Header.Set("Content-Type", "application/json")
	reqPost.Header.Set("X-Kyuu-Action", "1")
	respPost, err := client.Do(reqPost)
	if err != nil {
		t.Fatalf("POST /api/v1/missions/audit: %v", err)
	}
	_ = respPost.Body.Close()
	if respPost.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/v1/missions/audit in default mode expected 405, got %d", respPost.StatusCode)
	}

	cancelServe()
	if sErr := <-serveErrCh; sErr != nil {
		t.Fatalf("RunServe shutdown: %v", sErr)
	}
}

func TestDashboardConsoleMissionPolicyCeilingsAndDryRunWakeIsolation(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "kyuu.db")
	ledgerPath := filepath.Join(tmp, "audit.ledger.jsonl")

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	ledger, err := security.OpenLedger(ledgerPath)
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	g := GlobalOptions{Now: func() time.Time { return now }, NoLLM: true}
	trueVal := true
	falseVal := false

	// 1. Live AutoDefenseService in mode=auto: dry_run=true wake MUST NOT touch live AutoDefSvc!
	liveCfg := &core.Config{
		Storage:     core.StorageConfig{DBPath: dbPath, LedgerPath: ledgerPath},
		Enforcement: core.EnforcementConfig{Mode: core.EnforcementModeObserve},
	}
	liveAutoDef, err := NewAutoDefenseService(AutoDefenseServiceConfig{
		Global: g,
		Config: liveCfg,
		Store:  st,
		Ledger: ledger,
		Policy: anomaly.WakePolicy{
			Enabled:                true,
			Mode:                   core.AutoDefenseModeAuto,
			AllowWAFModify:         true,
			AllowFirewallHotDeploy: true,
			MinSeverity:            core.RiskHigh,
			MinConfidence:          70,
		},
	})
	if err != nil {
		t.Fatalf("NewAutoDefenseService(auto): %v", err)
	}
	defer func() { _ = liveAutoDef.Stop(ctx) }()

	ctrlObserveEnf := newDashboardConsoleController(dashboardConsoleConfig{
		ParentCtx:   ctx,
		Global:      g,
		Config:      liveCfg,
		Store:       st,
		Ledger:      ledger,
		AutoDefSvc:  liveAutoDef,
		Interactive: true,
		RunDefendFn: func(_ context.Context, _ dashboard.MissionDefendRequest) (string, error) {
			return "defend ok", nil
		},
	})
	defer ctrlObserveEnf.Close()

	// Dry-run wake executes isolated dry-run RunWake and NEVER triggers liveAutoDef.
	job, err := ctrlObserveEnf.StartWakeMission(ctx, dashboard.MissionWakeRequest{
		TargetID: "local",
		SourceIP: "198.51.100.55",
		DryRun:   &trueVal,
	}, "web:loopback")
	if err != nil {
		t.Fatalf("dry-run StartWakeMission failed: %v", err)
	}
	if !strings.Contains(job.Mode, "dry_run") {
		t.Errorf("expected dry_run job mode, got %q", job.Mode)
	}
	ctrlObserveEnf.Close()
	if liveAutoDef.Stats().WakesTriggered != 0 {
		t.Fatalf("dry_run=true wake MUST NOT fire live AutoDefSvc (wakes=%d)", liveAutoDef.Stats().WakesTriggered)
	}

	// 2. Defend privilege-escalation guards:
	// 2a. dry_run=true with auto_contain="auto" -> REJECTED
	if _, err := ctrlObserveEnf.StartDefendMission(ctx, dashboard.MissionDefendRequest{
		Target:      "host-01",
		AutoContain: "auto",
		DryRun:      &trueVal,
	}, "web:loopback"); err == nil {
		t.Fatal("expected dry_run=true + auto_contain=auto to be rejected")
	}

	// 2b. dry_run=false with auto_contain="auto" when enforcement.mode=observe -> REJECTED
	if _, err := ctrlObserveEnf.StartDefendMission(ctx, dashboard.MissionDefendRequest{
		Target:      "host-01",
		AutoContain: "auto",
		DryRun:      &falseVal,
	}, "web:loopback"); err == nil {
		t.Fatal("expected auto_contain=auto to be rejected when enforcement.mode=observe")
	}

	// 2c. dry_run=false when AutoDefenseService is in dry_run mode -> REJECTED for both defend & wake!
	dryAutoDef, err := NewAutoDefenseService(AutoDefenseServiceConfig{
		Global: g,
		Config: liveCfg,
		Store:  st,
		Ledger: ledger,
		Policy: anomaly.WakePolicy{
			Enabled:       true,
			Mode:          core.AutoDefenseModeDryRun,
			MinSeverity:   core.RiskHigh,
			MinConfidence: 70,
		},
	})
	if err != nil {
		t.Fatalf("NewAutoDefenseService(dry_run): %v", err)
	}
	defer func() { _ = dryAutoDef.Stop(ctx) }()

	ctrlDryAD := newDashboardConsoleController(dashboardConsoleConfig{
		ParentCtx:   ctx,
		Global:      g,
		Config:      liveCfg,
		Store:       st,
		Ledger:      ledger,
		AutoDefSvc:  dryAutoDef,
		Interactive: true,
	})
	defer ctrlDryAD.Close()

	if _, err := ctrlDryAD.StartDefendMission(ctx, dashboard.MissionDefendRequest{
		Target: "host-01",
		DryRun: &falseVal,
	}, "web:loopback"); err == nil {
		t.Fatal("expected live defend to be rejected when auto_defense.mode=dry_run")
	}
	if _, err := ctrlDryAD.StartWakeMission(ctx, dashboard.MissionWakeRequest{
		TargetID: "host-01",
		DryRun:   &falseVal,
	}, "web:loopback"); err == nil {
		t.Fatal("expected live wake to be rejected when auto_defense.mode=dry_run")
	}

	// 2d. dry_run=false with auto_contain="auto" when auto_defense.mode=approve_only -> REJECTED!
	approveAutoDef, err := NewAutoDefenseService(AutoDefenseServiceConfig{
		Global: g,
		Config: &core.Config{
			Storage:     core.StorageConfig{DBPath: dbPath, LedgerPath: ledgerPath},
			Enforcement: core.EnforcementConfig{Mode: core.EnforcementModeAuto},
		},
		Store:  st,
		Ledger: ledger,
		Policy: anomaly.WakePolicy{
			Enabled:                true,
			Mode:                   core.AutoDefenseModeApproveOnly,
			AllowWAFModify:         true,
			AllowFirewallHotDeploy: true,
			MinSeverity:            core.RiskHigh,
			MinConfidence:          70,
		},
	})
	if err != nil {
		t.Fatalf("NewAutoDefenseService(approve_only): %v", err)
	}
	defer func() { _ = approveAutoDef.Stop(ctx) }()

	ctrlApproveAD := newDashboardConsoleController(dashboardConsoleConfig{
		ParentCtx: ctx,
		Global:    g,
		Config: &core.Config{
			Storage:     core.StorageConfig{DBPath: dbPath, LedgerPath: ledgerPath},
			Enforcement: core.EnforcementConfig{Mode: core.EnforcementModeAuto},
		},
		Store:       st,
		Ledger:      ledger,
		AutoDefSvc:  approveAutoDef,
		Interactive: true,
	})
	defer ctrlApproveAD.Close()

	if _, err := ctrlApproveAD.StartDefendMission(ctx, dashboard.MissionDefendRequest{
		Target:      "host-01",
		AutoContain: "auto",
		DryRun:      &falseVal,
	}, "web:loopback"); err == nil {
		t.Fatal("expected auto_contain=auto to be rejected when auto_defense.mode=approve_only")
	}

	// 2e. When BOTH auto_defense.mode=auto (with permissions) AND enforcement.mode=auto (not stopped) -> ALLOWED,
	//     and blocked immediately if emergency stop ("stopped"="true") is set!
	autoEnfCfg := &core.Config{
		Storage:     core.StorageConfig{DBPath: dbPath, LedgerPath: ledgerPath},
		Enforcement: core.EnforcementConfig{Mode: core.EnforcementModeAuto},
	}
	fullAutoDef, err := NewAutoDefenseService(AutoDefenseServiceConfig{
		Global: g, Config: autoEnfCfg, Store: st, Ledger: ledger,
		Policy: anomaly.WakePolicy{
			Enabled: true, Mode: core.AutoDefenseModeAuto, AllowWAFModify: true, AllowFirewallHotDeploy: true,
			MinSeverity: core.RiskHigh, MinConfidence: 70,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fullAutoDef.Stop(ctx) }()
	ctrlFullAuto := newDashboardConsoleController(dashboardConsoleConfig{
		ParentCtx:   ctx,
		Global:      g,
		Config:      autoEnfCfg,
		Store:       st,
		Ledger:      ledger,
		AutoDefSvc:  fullAutoDef,
		Interactive: true,
		RunDefendFn: func(_ context.Context, _ dashboard.MissionDefendRequest) (string, error) {
			return "live auto defend ok", nil
		},
		RunWakeFn: func(_ context.Context, _ dashboard.MissionWakeRequest) (string, error) {
			return "live wake ok", nil
		},
	})
	defer ctrlFullAuto.Close()

	if _, err := ctrlFullAuto.StartDefendMission(ctx, dashboard.MissionDefendRequest{
		Target:      "host-01",
		AutoContain: "auto",
		DryRun:      &falseVal,
	}, "web:loopback"); err != nil {
		t.Fatalf("expected live auto defend to succeed under auto+auto policy, got: %v", err)
	}
	if _, err := ctrlFullAuto.StartWakeMission(ctx, dashboard.MissionWakeRequest{
		TargetID: "host-01",
		DryRun:   &falseVal,
	}, "web:loopback"); err != nil {
		t.Fatalf("expected live wake to succeed under auto policy, got: %v", err)
	}
	ctrlFullAuto.Close()

	// Activate emergency stop via canonical containment.EnforcementStateModeOverride ("mode_override"="observe") ->
	// BOTH DefenseSnapshot AND live defend/wake MUST reflect stopped=true and fail closed!
	if err := st.SetEnforcementState(ctx, containment.EnforcementStateModeOverride, core.EnforcementModeObserve); err != nil {
		t.Fatalf("SetEnforcementState: %v", err)
	}
	stoppedSnap, err := ctrlFullAuto.DefenseSnapshot(ctx)
	if err != nil {
		t.Fatalf("DefenseSnapshot(stopped): %v", err)
	}
	if !stoppedSnap.Stopped || stoppedSnap.EffectiveMode != core.EnforcementModeObserve {
		t.Fatalf("expected DefenseSnapshot to reflect mode_override=observe, got stopped=%t mode=%q",
			stoppedSnap.Stopped, stoppedSnap.EffectiveMode)
	}
	if _, err := ctrlFullAuto.StartDefendMission(ctx, dashboard.MissionDefendRequest{
		Target: "host-01",
		DryRun: &falseVal,
	}, "web:loopback"); err == nil {
		t.Fatal("expected live defend to be blocked while emergency stop is active")
	}
	if _, err := ctrlFullAuto.StartWakeMission(ctx, dashboard.MissionWakeRequest{
		TargetID: "host-01",
		DryRun:   &falseVal,
	}, "web:loopback"); err == nil {
		t.Fatal("expected live wake to be blocked while emergency stop is active")
	}
}
