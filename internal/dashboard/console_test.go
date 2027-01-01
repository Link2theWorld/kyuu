package dashboard_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

type stubConsoleController struct {
	mu           sync.Mutex
	stopped      bool
	approvedIDs  []string
	deniedIDs    []string
	rolledBack   []string
	lastDefend   *dashboard.MissionDefendRequest
	lastWake     *dashboard.MissionWakeRequest
	lastAudit    *dashboard.MissionAuditRequest
	anomalies    []anomaly.AnomalyEvent
	recentWakes  []dashboard.WakeSummaryView
	missions     []dashboard.MissionJobView
	failNextCall error
	blocked      func(rec core.EnforcementRecord, actor string) string
}

func (m *stubConsoleController) DefenseSnapshot(_ context.Context) (dashboard.DefenseRuntimeSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mode := "approve_only"
	if m.stopped {
		mode = "observe"
	}
	return dashboard.DefenseRuntimeSnapshot{
		ConfiguredMode:     "approve_only",
		EffectiveMode:      mode,
		Stopped:            m.stopped,
		EnforcementEnabled: true,
		AutoDefenseEnabled: true,
		MissionsEnabled:    true,
		Channels: dashboard.DefenseChannelsView{
			Host: 1,
			Edge: true,
		},
		AutoDefense: dashboard.AutoDefenseStatusView{
			Enabled:        true,
			Mode:           core.AutoDefenseModeDryRun,
			AllowWAFModify: true,
			TotalAnomalies: int64(len(m.anomalies)),
			TotalWakes:     int64(len(m.recentWakes)),
		},
		RecentWakes:     append([]dashboard.WakeSummaryView(nil), m.recentWakes...),
		Missions:        append([]dashboard.MissionJobView(nil), m.missions...),
		RecentAnomalies: append([]anomaly.AnomalyEvent(nil), m.anomalies...),
		ApproveBlocked:  m.blocked,
	}, nil
}

func (m *stubConsoleController) ApproveEnforcement(_ context.Context, id, actor string) (core.EnforcementRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failNextCall != nil {
		return core.EnforcementRecord{}, m.failNextCall
	}
	m.approvedIDs = append(m.approvedIDs, id)
	return core.EnforcementRecord{
		ID:        id,
		Kind:      "block_source",
		TargetID:  "host-01",
		Subject:   "198.51.100.77",
		Status:    core.EnforcementActive,
		Actor:     actor,
		CreatedAt: fixedNow,
		UpdatedAt: fixedNow,
	}, nil
}

func (m *stubConsoleController) DenyEnforcement(_ context.Context, id, actor string) (core.EnforcementRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deniedIDs = append(m.deniedIDs, id)
	return core.EnforcementRecord{
		ID:        id,
		Kind:      "block_source",
		TargetID:  "host-01",
		Subject:   "198.51.100.78",
		Status:    core.EnforcementRejected,
		Actor:     actor,
		CreatedAt: fixedNow,
		UpdatedAt: fixedNow,
	}, nil
}

func (m *stubConsoleController) AnswerAttack(context.Context, string, bool, string) error { return nil }

func (m *stubConsoleController) RollbackEnforcement(_ context.Context, id, actor, reason string) (core.EnforcementRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rolledBack = append(m.rolledBack, id+":"+reason)
	return core.EnforcementRecord{
		ID:        id,
		Kind:      "waf_rule",
		TargetID:  "edge",
		Subject:   "198.51.100.77",
		Status:    core.EnforcementRolledBack,
		Reason:    reason,
		Actor:     actor,
		CreatedAt: fixedNow,
		UpdatedAt: fixedNow,
	}, nil
}

func (m *stubConsoleController) EnforcementOff(_ context.Context, _ string) (dashboard.EnforcementToggleResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopped = true
	return dashboard.EnforcementToggleResult{
		Stopped:        true,
		EffectiveMode:  "observe",
		RolledBack:     2,
		Cancelled:      1,
		ClearedTargets: 1,
	}, nil
}

func (m *stubConsoleController) EnforcementOn(_ context.Context, _ string) (dashboard.EnforcementToggleResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopped = false
	return dashboard.EnforcementToggleResult{
		Stopped:       false,
		EffectiveMode: "approve_only",
	}, nil
}

func (m *stubConsoleController) ChangeOwner(context.Context, string, bool, string) error { return nil }

func (m *stubConsoleController) StartAuditMission(_ context.Context, req dashboard.MissionAuditRequest, actor string) (dashboard.MissionJobView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := req
	m.lastAudit = &cp
	job := dashboard.MissionJobView{
		ID:        "job-audit-1",
		Kind:      "audit",
		Target:    "all",
		Mode:      "full",
		Status:    "running",
		StartedAt: fixedNow.Format(time.RFC3339),
		Actor:     actor,
	}
	m.missions = append(m.missions, job)
	return job, nil
}

func (m *stubConsoleController) StartDefendMission(_ context.Context, req dashboard.MissionDefendRequest, actor string) (dashboard.MissionJobView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := req
	m.lastDefend = &cp
	job := dashboard.MissionJobView{
		ID:        "job-defend-1",
		Kind:      "defend",
		Target:    req.Target,
		Mode:      "posture · dry_run",
		Status:    "running",
		StartedAt: fixedNow.Format(time.RFC3339),
		Actor:     actor,
	}
	m.missions = append(m.missions, job)
	return job, nil
}

func (m *stubConsoleController) StartWakeMission(_ context.Context, req dashboard.MissionWakeRequest, actor string) (dashboard.MissionJobView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := req
	m.lastWake = &cp
	job := dashboard.MissionJobView{
		ID:        "job-wake-1",
		Kind:      "wake",
		Target:    req.TargetID,
		Mode:      "artex_agent",
		Status:    "running",
		StartedAt: fixedNow.Format(time.RFC3339),
		Actor:     actor,
	}
	m.missions = append(m.missions, job)
	return job, nil
}

func TestTopologyEndpointSSRAndFiltering(t *testing.T) {
	st, _, _ := seedTestStore(t)
	ctx := context.Background()

	// Seed an active enforcement record so mitigation edges appear in the topology graph.
	if err := st.PutEnforcementRecord(ctx, core.EnforcementRecord{
		ID:        "enf-active-01",
		Key:       "block_source:198.51.100.77",
		Kind:      "block_source",
		TargetID:  "host-02",
		Subject:   "198.51.100.77",
		Summary:   "Block canary intruder",
		Status:    core.EnforcementActive,
		Verdict:   "allow",
		Reason:    "Canary trigger",
		Source:    "intrusion",
		Candidate: `{"kind":"block_source"}`,
		CreatedAt: fixedNow.Add(-10 * time.Minute),
		UpdatedAt: fixedNow.Add(-10 * time.Minute),
	}); err != nil {
		t.Fatalf("PutEnforcementRecord: %v", err)
	}

	srv, err := dashboard.NewServer(dashboard.Config{
		Store: st,
		Now:   func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// 1. JSON GET /api/v1/topology
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/topology"))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/topology status=%d body=%s", rec.Code, rec.Body.String())
	}
	rawBody := rec.Body.String()
	if strings.Contains(rawBody, "https://canary.kyuu.example") {
		t.Fatalf("/api/v1/topology leaked raw decoy callback URL:\n%s", rawBody)
	}
	var topo dashboard.TopologyResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &topo); err != nil {
		t.Fatalf("decode TopologyResponse: %v", err)
	}
	if topo.Graph.Stats.NodeCount == 0 || len(topo.Graph.Nodes) == 0 {
		t.Fatalf("expected non-empty topology graph, got %+v", topo.Graph.Stats)
	}
	if len(topo.Layers) != 6 {
		t.Fatalf("expected 6 topology layers (0..5), got %d", len(topo.Layers))
	}
	for _, n := range topo.Graph.Nodes {
		if err := ui.ValidateCopy(n.Label); err != nil {
			t.Errorf("topology node %s label %q violated copy rules: %v", n.ID, n.Label, err)
		}
	}

	// 2. Filtered query (?kind=host&q=host-02)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/topology?kind=host&q=host-02"))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/topology filtered status=%d", rec.Code)
	}
	var filtered dashboard.TopologyResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &filtered); err != nil {
		t.Fatalf("decode filtered TopologyResponse: %v", err)
	}
	if len(filtered.Graph.Nodes) != 1 || filtered.Graph.Nodes[0].Host != "host-02" {
		t.Fatalf("expected 1 filtered host-02 node, got %+v", filtered.Graph.Nodes)
	}
}

func TestDefenseReadOnlyDefaultFailClosedAndSSR(t *testing.T) {
	st, _, _ := seedTestStore(t)
	ctx := context.Background()

	if err := st.PutEnforcementRecord(ctx, core.EnforcementRecord{
		ID:        "enf-pend-0001",
		Key:       "block_source:203.0.113.44",
		Kind:      "block_source",
		TargetID:  "host-01",
		Subject:   "203.0.113.44",
		Summary:   "Queue block on 203.0.113.44",
		Status:    core.EnforcementPending,
		Verdict:   "ask",
		Reason:    "Operator approval required",
		Source:    "intrusion",
		Candidate: `{"kind":"block_source"}`,
		CreatedAt: fixedNow,
		UpdatedAt: fixedNow,
	}); err != nil {
		t.Fatalf("PutEnforcementRecord: %v", err)
	}

	// Default server has EnableInteractive=false: read-only by default.
	if err := st.SetEnforcementState(ctx, "mode_override", core.EnforcementModeObserve); err != nil {
		t.Fatalf("SetEnforcementState mode_override: %v", err)
	}
	srv, err := dashboard.NewServer(dashboard.Config{
		Store: st,
		AppConfig: &core.Config{
			Enforcement: core.EnforcementConfig{Mode: core.EnforcementModeAuto},
		},
		Now: func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/defense"))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/defense status=%d", rec.Code)
	}
	var def dashboard.DefenseResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &def); err != nil {
		t.Fatalf("decode DefenseResponse: %v", err)
	}
	if def.Capabilities.Interactive {
		t.Fatal("default dashboard server must report capabilities.interactive=false")
	}
	if !def.Stopped || def.ConfiguredMode != core.EnforcementModeAuto || def.EffectiveMode != core.EnforcementModeObserve {
		t.Fatalf("expected mode_override=observe kill-switch to surface in GET /api/v1/defense, got stopped=%t configured=%q effective=%q",
			def.Stopped, def.ConfiguredMode, def.EffectiveMode)
	}
	if def.PendingCount != 1 || len(def.PendingActions) != 1 || def.PendingActions[0].CanApprove {
		t.Fatalf("unexpected pending actions in read-only mode: %+v", def.PendingActions)
	}

	// Every mutating endpoint MUST fail closed with 405 Method Not Allowed when EnableInteractive=false.
	for _, ep := range []string{
		"/api/v1/enforcement/enf-pend-0001/approve",
		"/api/v1/enforcement/enf-pend-0001/deny",
		"/api/v1/enforcement/enf-pend-0001/rollback",
		"/api/v1/enforcement/off",
		"/api/v1/enforcement/on",
		"/api/v1/missions/audit",
		"/api/v1/missions/defend",
		"/api/v1/missions/wake",
		"/api/v1/audits",
		"/api/v1/chats",
		"/api/v1/chats/c1/stop",
		"/api/v1/abuse/send",
		"/api/v1/abuse/1/drop",
		"/api/v1/settings/engine",
		"/api/v1/settings/blocking",
		"/api/v1/intrusions/0123456789ab/steps/0",
		"/api/v1/intrusions/0123456789ab/block",
		"/api/v1/alerts/ignore",
		"/api/v1/alerts/restore",
	} {
		req := httptest.NewRequest(http.MethodPost, ep, strings.NewReader(`{}`))
		req.RemoteAddr = "127.0.0.1:54321"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Kyuu-Action", "1")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("POST %s in default read-only mode expected 405, got %d", ep, rec.Code)
		}
	}
}

func TestInteractiveConsoleSecurityCSRFAuthAndLedger(t *testing.T) {
	st, _, _ := seedTestStore(t)
	ledgerPath := filepath.Join(t.TempDir(), "audit.ledger.jsonl")
	ledger, err := security.OpenLedger(ledgerPath)
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}

	stub := &stubConsoleController{}
	const bearerToken = "kyuu-interactive-secret-token-7788"

	srv, err := dashboard.NewServer(dashboard.Config{
		Store:             st,
		Ledger:            ledger,
		AuthToken:         bearerToken,
		Now:               func() time.Time { return fixedNow },
		EnableInteractive: true,
		Console:           stub,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	newAuthPost := func(path, body string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787"+path, strings.NewReader(body))
		req.RemoteAddr = "127.0.0.1:54321"
		req.Host = "127.0.0.1:8787"
		req.Header.Set("Authorization", "Bearer "+bearerToken)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Kyuu-Action", "1")
		req.Header.Set("Origin", "http://127.0.0.1:8787")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		return req
	}

	// 1. Unauthenticated POST -> 401
	unauth := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/api/v1/enforcement/act-1/approve", strings.NewReader(`{}`))
	unauth.RemoteAddr = "127.0.0.1:54321"
	unauth.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, unauth)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST expected 401, got %d", rec.Code)
	}

	// 2. Read-only routes STILL reject POST/PUT/DELETE with 405 even in interactive mode.
	for _, roPath := range []string{"/api/v1/overview", "/api/v1/findings", "/api/v1/topology", "/api/v1/defense"} {
		req := newAuthPost(roPath, `{}`)
		rec = httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("POST %s expected 405, got %d", roPath, rec.Code)
		}
	}

	// 3. CSRF / Origin checks MUST fail closed with 403 Forbidden.
	csrfCases := []struct {
		name   string
		mutate func(*http.Request)
	}{
		{"cross_origin", func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }},
		{"null_origin", func(r *http.Request) { r.Header.Set("Origin", "null") }},
		{"cross_site_fetch", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }},
		{"form_without_json_or_action_header", func(r *http.Request) {
			r.Header.Del("X-Kyuu-Action")
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}},
	}
	for _, tc := range csrfCases {
		req := newAuthPost("/api/v1/enforcement/act-1/approve", `{}`)
		tc.mutate(req)
		rec = httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("CSRF case %s expected 403, got %d (body=%s)", tc.name, rec.Code, rec.Body.String())
		}
	}

	// 4. Valid authenticated same-origin approve / deny / rollback / off / on
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, newAuthPost("/api/v1/enforcement/act-1/approve", `{}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("approve expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, newAuthPost("/api/v1/enforcement/act-2/deny", `{}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("deny expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, newAuthPost("/api/v1/enforcement/act-3/rollback", `{"reason":"false positive"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("rollback expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, newAuthPost("/api/v1/enforcement/off", `{}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("enforcement off expected 200, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, newAuthPost("/api/v1/enforcement/on", `{}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("enforcement on expected 200, got %d", rec.Code)
	}

	// 5. Missions: audit, defend (defaults strictly to dry_run=true), wake
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, newAuthPost("/api/v1/missions/audit", `{"only_new":true}`))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("mission audit expected 202, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, newAuthPost("/api/v1/missions/defend", `{}`))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("mission defend without target expected 400, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, newAuthPost("/api/v1/missions/defend", `{"target":"host-01","mode":"posture"}`))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("mission defend expected 202, got %d: %s", rec.Code, rec.Body.String())
	}
	if stub.lastDefend == nil || stub.lastDefend.DryRun == nil || !*stub.lastDefend.DryRun {
		t.Fatalf("mission defend must default strictly to dry_run=true, got %+v", stub.lastDefend)
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, newAuthPost("/api/v1/missions/wake", `{"target_id":"host-02"}`))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("mission wake expected 202, got %d: %s", rec.Code, rec.Body.String())
	}
	if stub.lastWake == nil || stub.lastWake.DryRun == nil || !*stub.lastWake.DryRun {
		t.Fatalf("mission wake must default strictly to dry_run=true, got %+v", stub.lastWake)
	}

	// 6. Oversized payload rejected (> 64 KiB)
	huge := `{"reason":"` + strings.Repeat("A", 70*1024) + `"}`
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, newAuthPost("/api/v1/enforcement/act-3/rollback", huge))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized body expected 400, got %d", rec.Code)
	}

	// 7. SHA-256 hash-chain audit ledger integrity check
	if err := ledger.Verify(); err != nil {
		t.Fatalf("ledger.Verify failed: %v", err)
	}
	entries, err := ledger.List()
	if err != nil {
		t.Fatalf("ledger.List: %v", err)
	}
	if len(entries) != 8 {
		t.Fatalf("expected 8 ledger entries for 8 valid mutations, got %d", len(entries))
	}
	if entries[0].Action != "dashboard.enforcement.approve" || entries[0].Actor != "web:bearer" {
		t.Errorf("unexpected first ledger entry: %+v", entries[0])
	}
}

func TestInteractiveRequiresLedgerAndRejectsLoopbackDNSRebinding(t *testing.T) {
	st, _, _ := seedTestStore(t)
	stub := &stubConsoleController{}

	// 1. Fail closed when EnableInteractive=true without a SHA-256 audit ledger.
	if _, err := dashboard.NewServer(dashboard.Config{
		Store:             st,
		EnableInteractive: true,
		Console:           stub,
	}); err == nil {
		t.Fatal("expected NewServer to reject EnableInteractive=true when Ledger is nil")
	}

	ledger, err := security.OpenLedger(filepath.Join(t.TempDir(), "audit.ledger.jsonl"))
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}

	// 2. Tokenless loopback interactive mode MUST reject DNS-rebinding Host headers (non-loopback Host).
	srv, err := dashboard.NewServer(dashboard.Config{
		Store:             st,
		Ledger:            ledger,
		Now:               func() time.Time { return fixedNow },
		EnableInteractive: true,
		Console:           stub,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	rebindReq := httptest.NewRequest(http.MethodPost, "http://evil.example:8787/api/v1/enforcement/act-1/approve", strings.NewReader(`{}`))
	rebindReq.RemoteAddr = "127.0.0.1:54321"
	rebindReq.Host = "evil.example:8787"
	rebindReq.Header.Set("Origin", "http://evil.example:8787")
	rebindReq.Header.Set("Content-Type", "application/json")
	rebindReq.Header.Set("X-Kyuu-Action", "1")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, rebindReq)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("DNS-rebinding Host expected 401 Unauthorized, got %d (body=%s)", rec.Code, rec.Body.String())
	}

	// 3. Legitimate loopback Host headers (127.0.0.1, localhost, [::1]) succeed cleanly.
	for _, host := range []string{"127.0.0.1:8787", "localhost:8787", "[::1]:8787"} {
		okReq := httptest.NewRequest(http.MethodPost, "http://"+host+"/api/v1/enforcement/act-1/approve", strings.NewReader(`{}`))
		okReq.RemoteAddr = "127.0.0.1:54321"
		okReq.Host = host
		okReq.Header.Set("Origin", "http://"+host)
		okReq.Header.Set("Content-Type", "application/json")
		okReq.Header.Set("X-Kyuu-Action", "1")
		rec = httptest.NewRecorder()
		srv.ServeHTTP(rec, okReq)
		if rec.Code != http.StatusOK {
			t.Errorf("loopback Host %s expected 200 OK, got %d (body=%s)", host, rec.Code, rec.Body.String())
		}
	}
}

func TestSSELiveStreamDeliveryRedactionAndSubscriberCap(t *testing.T) {
	st, _, _ := seedTestStore(t)
	srv, err := dashboard.NewServer(dashboard.Config{
		Store: st,
		Now:   func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ts := httptest.NewServer(srv)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/stream", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/stream: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stream status=%d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}

	scanner := bufio.NewScanner(resp.Body)
	readEvent := func() (eventName, dataLine string) {
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "event: ") {
				eventName = strings.TrimPrefix(line, "event: ")
			} else if strings.HasPrefix(line, "data: ") {
				dataLine = strings.TrimPrefix(line, "data: ")
			} else if line == "" && dataLine != "" {
				return eventName, dataLine
			}
		}
		return eventName, dataLine
	}

	// 1. Initial connected frame
	evName, evData := readEvent()
	if evName != "connected" || !strings.Contains(evData, `"kind":"connected"`) {
		t.Fatalf("expected connected SSE frame, got event=%q data=%q", evName, evData)
	}

	// 2. Publish live event containing raw secret + clickable URL + exclamation mark -> must be scrubbed!
	srv.PublishEvent(dashboard.StreamEvent{
		Kind:     "intrusion",
		Target:   "host-02",
		Severity: string(core.RiskIntrusion),
		Summary:  "Decoy triggered! AKIAIOSFODNN7EXAMPLE https://canary.kyuu.example/tok",
		Data: map[string]any{
			"api_key": "sk-live-abcdefghijklmnopqrstuvwx123456",
			"url":     "https://canary.kyuu.example/tok",
		},
	})

	evName, evData = readEvent()
	if evName != "intrusion" {
		t.Fatalf("expected intrusion SSE event, got %q (data=%s)", evName, evData)
	}
	for _, forbidden := range []string{"AKIAIOSFODNN7EXAMPLE", "sk-live-abcdefghijklmnopqrstuvwx123456", "https://canary.kyuu.example", "!"} {
		if strings.Contains(evData, forbidden) {
			t.Errorf("SSE event leaked forbidden substring %q: %s", forbidden, evData)
		}
	}
	if !strings.Contains(evData, "hxxps[://]canary[.]kyuu[.]example") {
		t.Errorf("SSE event missing defanged URL: %s", evData)
	}

	// 3. EventBus bounded subscriber cap check (MaxStreamSubscribers = 32)
	bus := dashboard.NewEventBus(func() time.Time { return fixedNow })
	var ids []uint64
	for i := 0; i < dashboard.MaxStreamSubscribers; i++ {
		id, _, ok := bus.Subscribe()
		if !ok {
			t.Fatalf("expected subscriber %d to succeed", i+1)
		}
		ids = append(ids, id)
	}
	if _, _, ok := bus.Subscribe(); ok {
		t.Fatal("expected subscriber beyond MaxStreamSubscribers to be rejected")
	}
	bus.Unsubscribe(ids[0])
	if id, _, ok := bus.Subscribe(); !ok {
		t.Fatal("expected subscriber to succeed after unsubscribe")
	} else {
		bus.Unsubscribe(id)
	}
	for _, id := range ids[1:] {
		bus.Unsubscribe(id)
	}
	if bus.SubscriberCount() != 0 {
		t.Fatalf("expected 0 subscribers after cleanup, got %d", bus.SubscriberCount())
	}

	// Live chat_text events must not evict queued events and must sanitize their text.
	chatSubID, chatCh, ok := bus.Subscribe()
	if !ok {
		t.Fatal("subscribe chat_text")
	}
	bus.Publish(dashboard.StreamEvent{Kind: "intrusion", Target: "host-02", Summary: "Decoy triggered"})
	bus.Publish(dashboard.StreamEvent{Kind: "chat", Summary: "Chat updated", Data: map[string]any{"chat_id": "c1", "running": false}})
	for i := 0; i < dashboard.StreamClientBufferSize; i++ {
		bus.Publish(dashboard.StreamEvent{
			Kind: dashboard.StreamChatText,
			Data: map[string]any{"chat_id": "c1", "text": "http://evil.example \u202e <script>"},
		})
	}
	bus.Unsubscribe(chatSubID)
	if got := len(chatCh); got != dashboard.StreamClientBufferSize/2 {
		t.Fatalf("chat_text queued %d events, want %d", got, dashboard.StreamClientBufferSize/2)
	}
	first, second, third := <-chatCh, <-chatCh, <-chatCh
	if first.Kind != "intrusion" || second.Kind != "chat" {
		t.Fatalf("chat_text evicted queued events: got %q, %q", first.Kind, second.Kind)
	}
	if third.Kind != dashboard.StreamChatText {
		t.Fatalf("expected chat_text event, got %q", third.Kind)
	}
	gotText, _ := third.Data["text"].(string)
	if strings.Contains(gotText, "http://evil.example") || strings.Contains(gotText, "\u202e") || !strings.Contains(gotText, "hxxp[://]evil[.]example") {
		t.Errorf("chat_text was not sanitized: %q", gotText)
	}
	if secretEv := bus.Publish(dashboard.StreamEvent{
		Kind: dashboard.StreamChatText,
		Data: map[string]any{"chat_id": "c1", "text": "AKIAIOSFODNN7EXAMPLE"},
	}); strings.Contains(secretEv.Data["text"].(string), "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("chat_text leaked secret: %q", secretEv.Data["text"])
	}

	// Verify slow subscriber never blocks Publish.
	slowID, _, ok := bus.Subscribe()
	if !ok {
		t.Fatal("subscribe slow")
	}
	defer bus.Unsubscribe(slowID)
	for i := 0; i < dashboard.StreamClientBufferSize*3; i++ {
		bus.Publish(dashboard.StreamEvent{Kind: "info", Summary: "burst"})
	}
	if len(bus.Recent(5)) != 5 {
		t.Fatalf("expected 5 recent events, got %d", len(bus.Recent(5)))
	}
	var unused bytes.Buffer
	_ = unused
}
