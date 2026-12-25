package fieldreplay

import (
	"context"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/app"
	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// firewalls records what the servers are told to block.
type firewalls struct {
	mu      sync.Mutex
	servers []string
	blocked map[string][]string // sources by server
	other   []string            // any other action
}

func (f *firewalls) Name() string { return "recorder" }

func (f *firewalls) Available(server string) bool { return slices.Contains(f.servers, server) }

func (f *firewalls) Enforce(_ context.Context, server string, req containment.EnforceRequest) (containment.EnforceReceipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case req.Op != containment.EnforceApply:
	case req.Kind == containment.ActionBlockSource:
		f.blocked[server] = append(f.blocked[server], req.Src)
	default:
		f.other = append(f.other, server+" "+string(req.Kind))
	}
	rc := containment.EnforceReceipt{Op: string(req.Op), Status: "ok", ID: req.ID, Rules: 1}
	rc.LoginsRead.Open, rc.LoginsRead.Log = true, true
	return rc, nil
}

// sites answers for every site: KYUU requests those of a server before and after a block.
type sites struct{}

func (sites) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: req}, nil
}

// defend hands the events to KYUU in auto mode one after the other, as kyuu serve does. It looks after two servers. The last
// audit saw that the second one writes the sshd log and answers for the site of the scenarios.
func defend(t *testing.T, events []anomaly.AnomalyEvent) (*firewalls, []anomaly.WakeRecord) {
	t.Helper()
	dir := t.TempDir()
	cfg := core.DefaultConfig()
	cfg.Storage.DBPath, cfg.Storage.LedgerPath = filepath.Join(dir, "kyuu.db"), filepath.Join(dir, "ledger.jsonl")
	cfg.Targets = []core.TargetConfig{
		{ID: "mail-01", Type: core.TargetTypeSSH, Host: "203.0.113.200"},
		{ID: "web-01", Type: core.TargetTypeSSH, Host: "203.0.113.201"},
	}
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.UpsertFacts(context.Background(), []core.Fact{
		core.NewFact("ssh", "mail-01", collectors.FactHostMeta, "mail-01", map[string]any{"hostname": "mail"}),
		core.NewFact("ssh", "web-01", collectors.FactHostMeta, "web-01", map[string]any{"hostname": logHost + ".example.test"}),
		core.NewFact("ssh", "web-01", collectors.FactHostProxyRoute, "site", map[string]any{"host": "www.example.test " + defaultHost}),
	}); err != nil {
		t.Fatal(err)
	}
	ledger, err := security.OpenLedger(cfg.Storage.LedgerPath)
	if err != nil {
		t.Fatal(err)
	}
	policy := anomaly.DefaultWakePolicy()
	policy.Enabled, policy.Mode, policy.AllowFirewallHotDeploy = true, core.AutoDefenseModeAuto, true
	policy.CoalesceWindow = 0
	fw := &firewalls{servers: []string{"mail-01", "web-01"}, blocked: make(map[string][]string)}
	var now time.Time
	svc, err := app.NewAutoDefenseService(app.AutoDefenseServiceConfig{
		Global: app.GlobalOptions{NoLLM: true, Now: func() time.Time { return now }, HTTPClient: &http.Client{Transport: sites{}}},
		Config: &cfg, Store: st, Ledger: ledger, Policy: policy,
		HotDeployOptions: app.HotDeployOptions{Host: fw},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = svc.Stop(context.Background()) }()
	var records []anomaly.WakeRecord
	for _, ev := range events {
		now = ev.ObservedAt
		rec, err := svc.SubmitAndWait(context.Background(), ev)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, rec)
	}
	return fw, records
}

// TestAttacksEndAtTheFirewall takes the logs of a scenario to the end: an attack rated HIGH or worse is blocked, on the server
// that it was made on, unless a person has to decide, and nothing happens to an ordinary visitor.
func TestAttacksEndAtTheFirewall(t *testing.T) {
	for _, s := range loadScenarios(t) {
		if s.Snapshot != nil {
			continue
		}
		t.Run(s.ID, func(t *testing.T) {
			events, _ := replay(t, s)
			fw, records := defend(t, events)
			client := func(n int) string {
				return core.ClientKey(expand(strings.ReplaceAll(s.Steps[0].IP, "{r}", strconv.Itoa(n)), n))
			}
			nothing, source := map[string][]string{}, map[string][]string{"web-01": {client(1)}}
			want := []map[string][]string{nothing, source}
			switch {
			case s.Benign, s.Set == setNotices:
				want = want[:1]
			case s.Expect.Ask || client(1) != client(2): // to block many clients is to block their network, which a person approves
				asked := func(r anomaly.WakeRecord) bool {
					return r.Result != nil && r.Result.ActionStatuses["pending_approval"] > 0
				}
				if !slices.ContainsFunc(records, asked) {
					t.Errorf("nobody was asked: %+v", records)
				}
				want = want[:1]
			case core.RiskLevel(s.Expect.MinSeverity).Weight() >= core.RiskHigh.Weight():
				want = want[1:]
			}
			if !slices.ContainsFunc(want, func(w map[string][]string) bool { return maps.EqualFunc(fw.blocked, w, slices.Equal) }) {
				t.Errorf("blocked %v, want %v", fw.blocked, want)
			}
			if misplaced := slices.DeleteFunc(fw.other, func(a string) bool { return !s.Benign && a == "web-01 rate_limit_port" }); len(misplaced) > 0 {
				t.Errorf("also did %v", misplaced)
			}
		})
	}
}
