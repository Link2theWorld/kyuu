package dashboard_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloud"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/target"
)

func hostFacts(id string, meta map[string]any) []core.Fact {
	data := map[string]any{"hostname": id, "os_id": "debian"}
	for k, v := range meta {
		data[k] = v
	}
	return []core.Fact{
		core.NewFact("ssh", id, "host.meta", "meta", data),
		core.NewFact("ssh", id, "host.socket", "tcp:443", map[string]any{"port": 443, "proto": "tcp", "bind": "0.0.0.0", "process": "nginx"}),
	}
}

func targetFailure(id, text string) core.SourceFailure {
	return core.SourceFailure{Kind: core.SourceKindTarget, ID: id, Error: text}
}

// missedConfig is a console after two audits. The last one read web-1, and db-1 without its ports. old-1 is
// no longer in kyuu.yaml, and new-1 was added after the audit.
func missedConfig(t *testing.T) dashboard.Config {
	t.Helper()
	ctx := context.Background()
	st := openEmptyStore(t)
	if _, err := st.UpsertFacts(ctx, slices.Concat(
		hostFacts("web-1", map[string]any{core.HostMetaUnread: []string{
			"firewall: needs root (nft list ruleset)",
			"firewall: permission denied (/etc/ufw)",
			"services, containers and sshd settings: the collector installed on the host is older, run kyuu-target-init.sh again",
			"passwords and keys in files: closed to other accounts (/srv/api/.env)",
			"passwords and keys in files: the search stopped after 20 seconds (.env and Compose files)",
			"repo_paths: not found on the KYUU host (/srv/ap)",
			"compose_paths: not found on the KYUU host (/srv/ap/compose.yaml)",
			"container ports: the containers behind them are not visible (8080/tcp)",
			"proxy_config_paths: not found on the KYUU host (/srv/ap/Caddyfile)",
		}}),
		hostFacts("web-2", nil), hostFacts("old-1", nil),
		hostFacts("db-1", map[string]any{core.HostMetaSocketsUncollected: true})[:1],
	)); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceFailedSources(ctx, []core.SourceFailure{
		{Kind: core.SourceKindCloud, ID: "aws:prod", Error: "cloud: aws ec2 action DescribeInstances returned status 403"},
		{Kind: core.SourceKindTrust, ID: "global", Error: "HTTP 500"},
		targetFailure("web-2", "collectors: ssh handshake 192.0.2.12:22: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none publickey], no supported methods remain"),
		targetFailure("web-3", "collectors: dial ssh 192.0.2.13:22: dial tcp 192.0.2.13:22: i/o timeout"),
		targetFailure("db-1", core.ErrSocketsNotRead.Error()),
	}, []string{"web-1", "db-1"}); err != nil {
		t.Fatal(err)
	}
	return consoleConfig(st, "web-1", "web-2", "web-3", "db-1", "new-1")
}

// consoleConfig is the console of a kyuu serve with these servers in kyuu.yaml.
func consoleConfig(st *store.Store, servers ...string) dashboard.Config {
	cfg := &core.Config{}
	for _, id := range servers {
		cfg.Targets = append(cfg.Targets, core.TargetConfig{ID: id})
	}
	return dashboard.Config{
		Store: st, AppConfig: cfg, Now: func() time.Time { return fixedNow },
		Coverage: func(ctx context.Context) (core.Coverage, error) {
			cov, err := st.Coverage(ctx)
			facts, ferr := st.ListFacts(ctx, "", "")
			return cov.WithTargets(cfg.Targets, facts), errors.Join(err, ferr)
		},
	}
}

// missedHomes returns GET home as JSON after audits that did not read everything: missed is missedConfig, urgent
// has a critical problem too. The last audit stopped as a whole, or never ran. unread missed a part of a server, and
// lookup did not compare its packages with advisories.
func missedHomes(t *testing.T) string {
	t.Helper()
	urgent := missedConfig(t)
	if _, err := urgent.Store.UpsertPartialScanFindings(context.Background(), []core.Finding{envLeak("web-2")}, fixedNow, nil); err != nil {
		t.Fatal(err)
	}
	stopped := missedConfig(t)
	stopAudit(t, stopped.Store)
	with := func(part string) dashboard.HomeResponse {
		st := openEmptyStore(t)
		if _, err := st.UpsertFacts(context.Background(), hostFacts("web-1", map[string]any{core.HostMetaUnread: []string{part}})); err != nil {
			t.Fatal(err)
		}
		return getHome(t, consoleConfig(st, "web-1"))
	}
	homes, err := json.Marshal(map[string]dashboard.HomeResponse{
		"missed": getHome(t, missedConfig(t)), "urgent": getHome(t, urgent), "stopped": getHome(t, stopped),
		"never":  getHome(t, consoleConfig(openEmptyStore(t), "web-1", "web-2")),
		"unread": with("firewall: needs root (nft list ruleset)"),
		"lookup": with("advisories: not compared with those for Debian 12 yet, run kyuu intel sync --inventory"),
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(homes)
}

func TestHomeNamesWhatTheLastAuditMissed(t *testing.T) {
	cfg := missedConfig(t)
	var scored []string
	cfg.ZeroTrustEvaluator = func(eval core.EvalContext, _ []core.Finding) core.ZeroTrustScore {
		for _, f := range eval.FactsOfKind("host.meta") {
			scored = append(scored, f.TargetID)
		}
		return core.ZeroTrustScore{}
	}
	home := getHome(t, cfg)

	type state struct {
		id, why string
		ports   int
		unread  []string
		setup   bool
	}
	var got []state
	for _, s := range home.Servers {
		got = append(got, state{s.ID, s.Why, len(s.Open) + len(s.Inside), s.Unread, s.Setup})
	}
	if want := []state{
		{"db-1", "ports", 0, []string{}, false},
		{"new-1", "no_results", 0, []string{}, false},
		{"web-1", "", 1, []string{"firewall", "services", "files", "repo_paths", "containers", "proxy"}, true},
		{"web-2", "login", 0, []string{}, false},
		{"web-3", "unreachable", 0, []string{}, false},
	}; !reflect.DeepEqual(got, want) {
		t.Errorf("servers %+v\nwant    %+v", got, want)
	}
	if want := []dashboard.HomeMiss{{Kind: "cloud", ID: "aws:prod", Why: "permission"}, {Kind: "trust", ID: "GitHub", Why: "other"}}; !reflect.DeepEqual(home.Missed, want) {
		t.Errorf("missed %+v, want %+v", home.Missed, want)
	}
	if slices.Sort(scored); home.Checked != 2 || !slices.Equal(scored, []string{"db-1", "web-1"}) || home.Audit != "" {
		t.Errorf("audit %q, %d servers checked, the score covers %v", home.Audit, home.Checked, scored)
	}
}

// The setup of kyuu init helps with a part that needs root or a newer collector, on a server that KYUU logs in to, and
// a sync with software that nobody looked up.
func TestHomeKnowsWhatMakesAPartReadable(t *testing.T) {
	for _, tc := range []struct {
		collector, part, name string
		setup, sync           bool
	}{
		{"ssh", "firewall: needs root (ufw status verbose, nft list ruleset)", "firewall", true, false},
		{"ssh", "services, containers and sshd settings: the collector installed on the host is older, run kyuu-target-init.sh again", "services", true, false},
		{"ssh", "running kernel: the collector installed on the host is older, run kyuu-target-init.sh again", "kernel", true, false},
		{"ssh", "containers: docker did not answer (docker ps)", "containers", false, false},
		{"ssh", "repo_paths: needs root (/srv/app)", "repo_paths", false, false},
		{"local", "firewall: needs root (nft list ruleset)", "firewall", false, false},
		{"local", "advisories: not compared with those for Debian 12 yet, run kyuu intel sync --inventory", "advisories", false, true},
		{"ssh", "advisories: none for Ubuntu 20.04 since 2025-05", "advisories", false, false},
	} {
		st := openEmptyStore(t)
		meta := core.NewFact(tc.collector, "web-1", "host.meta", "meta", map[string]any{"hostname": "web-1", core.HostMetaUnread: []string{tc.part}})
		if _, err := st.UpsertFacts(context.Background(), []core.Fact{meta}); err != nil {
			t.Fatal(err)
		}
		servers := getHome(t, consoleConfig(st, "web-1")).Servers
		if len(servers) != 1 || !slices.Equal(servers[0].Unread, []string{tc.name}) || servers[0].Setup != tc.setup || servers[0].Sync != tc.sync {
			t.Errorf("%s, %q: %+v, want %s, setup %v, sync %v", tc.collector, tc.part, servers, tc.name, tc.setup, tc.sync)
		}
	}
}

// Results of an earlier audit do not count for a server that the last one did not read.
func TestHomeOfAnAuditThatReadNothing(t *testing.T) {
	cfg := missedConfig(t)
	if home := getHome(t, cfg); home.Score == nil {
		t.Fatal("no score for the servers that were read")
	}
	check := func(name, audit string, home dashboard.HomeResponse) {
		t.Helper()
		if home.Audit != audit || home.Checked != 0 || home.Score != nil || len(home.Servers) == 0 {
			t.Errorf("%s: audit %q, %d of %d servers checked, score %v", name, home.Audit, home.Checked, len(home.Servers), home.Score)
		}
		for _, s := range home.Servers {
			if s.Why == "" || len(s.Open)+len(s.Inside) != 0 {
				t.Errorf("%s: %s passes for a server that was read: %+v", name, s.ID, s)
			}
		}
	}

	var failed []core.SourceFailure
	for _, target := range cfg.AppConfig.Targets {
		failed = append(failed, targetFailure(target.ID, "stat fixture_path: no such file or directory"))
	}
	if err := cfg.Store.ReplaceFailedSources(context.Background(), failed, nil); err != nil {
		t.Fatal(err)
	}
	check("every server failed", "", getHome(t, cfg))

	check("before the first audit", dashboard.AuditNone, getHome(t, consoleConfig(openEmptyStore(t), "web-1", "web-2")))

	full, _, _ := seedTestStore(t)
	stopAudit(t, full)
	stopped := getHome(t, consoleConfig(full, "host-01"))
	check("the last audit stopped", dashboard.AuditFailed, stopped)
	if len(stopped.Alerts) != 7 {
		t.Errorf("%d alerts are left of the audit before it", len(stopped.Alerts))
	}
}

// stopAudit records an audit that stopped before it stored its results.
func stopAudit(t *testing.T, st *store.Store) {
	t.Helper()
	stopped := core.SourceFailure{Kind: core.SourceKindAudit, Error: "broken rule"}
	if err := st.ReplaceFailedSources(context.Background(), []core.SourceFailure{stopped}, nil); err != nil {
		t.Fatal(err)
	}
}

// An audit can end while a page is put together. The facts of its round must not come without the findings.
func TestPagesReadTheFindingsLast(t *testing.T) {
	config := func() dashboard.Config {
		cfg := consoleConfig(openEmptyStore(t), "web-1")
		coverage := cfg.Coverage
		cfg.Coverage = func(ctx context.Context) (core.Coverage, error) {
			_, findings := cfg.Store.UpsertPartialScanFindings(ctx, []core.Finding{envLeak("web-1")}, fixedNow, nil)
			_, facts := cfg.Store.UpsertFacts(ctx, hostFacts("web-1", nil))
			if err := errors.Join(findings, facts); err != nil {
				t.Fatal(err)
			}
			return coverage(ctx)
		}
		return cfg
	}
	if home := getHome(t, config()); len(home.Alerts) != 1 {
		t.Errorf("home: %d servers without a problem and %d alerts", len(home.Servers), len(home.Alerts))
	}
	if overview := getOverview(t, config()); overview.ActiveFindings != 1 {
		t.Errorf("overview: %q with %d findings", overview.Header, overview.ActiveFindings)
	}
}

func envLeak(host string) core.Finding {
	f := core.Finding{
		RuleID: "secrets.env_leak", Severity: core.RiskCritical, Status: core.StatusNew, Title: "Password in .env",
		Asset: core.Asset{ID: host, Host: host, Scope: core.AssetScopeHost}, FirstSeenAt: fixedNow, LastSeenAt: fixedNow,
	}
	f.EnsureFingerprint("")
	return f
}

// An address that gave no answer from outside is not a healthy server. One that did was not read inside.
func TestHomeOfServersSeenFromTheOutside(t *testing.T) {
	st := openEmptyStore(t)
	home := func(facts ...core.Fact) dashboard.HomeResponse {
		t.Helper()
		if _, err := st.UpsertFacts(context.Background(), facts); err != nil {
			t.Fatal(err)
		}
		return getHome(t, dashboard.Config{Store: st, Now: func() time.Time { return fixedNow }})
	}
	silent := home(
		core.NewFact(core.CollectorTargetL0, "ip-1", "host.meta", "ip-1", map[string]any{
			"public_ip": "192.0.2.10", core.HostMetaUnreached: "no answer from 192.0.2.10 on 20 ports",
		}),
		core.NewFact(core.CollectorTargetL0, "ip-1", "external.cdn", "ip-1", map[string]any{"host": "192.0.2.10"}),
	)
	if len(silent.Servers) != 1 || silent.Servers[0].Why != "unreachable" || silent.Checked != 0 || silent.Score != nil {
		t.Errorf("score %v, %d checked, servers %+v", silent.Score, silent.Checked, silent.Servers)
	}
	seen := home(core.NewFact(core.CollectorTargetL0, "ip-2", "host.meta", "ip-2", map[string]any{
		"public_ip": "192.0.2.20", core.HostMetaUnread: []string{target.UnreadInside},
	}))
	if len(seen.Servers) != 2 || seen.Checked != 1 || seen.Servers[1].Why != "" || !slices.Equal(seen.Servers[1].Unread, []string{"inside"}) {
		t.Errorf("%d checked, servers %+v", seen.Checked, seen.Servers)
	}
}

func getOverview(t *testing.T, cfg dashboard.Config) (overview dashboard.OverviewResponse) {
	t.Helper()
	srv, err := dashboard.NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/overview"))
	if err := json.Unmarshal(rec.Body.Bytes(), &overview); err != nil {
		t.Fatal(err)
	}
	return overview
}

func TestOverviewCountsOnlyTheServersThatWereRead(t *testing.T) {
	overview := getOverview(t, missedConfig(t))
	if overview.HostsScanned != 2 || !strings.Contains(overview.Header, "2 hosts") || len(overview.FailedSources) != 6 || len(overview.Unread) != 9 {
		t.Errorf("%q, %d hosts, failed %+v, unread %+v", overview.Header, overview.HostsScanned, overview.FailedSources, overview.Unread)
	}
}

// The console says why a source was not read in the language of the page.
func TestReasonsOfAMissHaveCopy(t *testing.T) {
	js := dashboard.EmbeddedScripts()["i18n.js"]
	hasCopy := func(key string) {
		t.Helper()
		if !strings.Contains(js, "\n  '"+key+"': [") {
			t.Errorf("i18n.js has no copy for %q", key)
		}
	}
	reasons := []struct{ why, text string }{
		{"no_results", core.ErrNoResults.Error()},
		{"ports", core.ErrSocketsNotRead.Error()},
		{"unreachable", "no answer from 192.0.2.10 on 20 ports"},
		{"unreachable", "no address for web-1.example.com"},
		{"unreachable", `Get "https://api.example.com/users": dial tcp: lookup api.example.com: no such host`},
		{"unreachable", "collectors: ssh handshake 192.0.2.10:22: ssh: handshake failed: EOF"},
		{"host_key_changed", "collectors: ssh host key for 192.0.2.10:22 is revoked in known_hosts"},
		{"host_key", "collectors: known_hosts: file does not exist: run `ssh-keyscan -p 22 192.0.2.10 >> /root/known_hosts`"},
		{"no_key", "no SSH key: run `kyuu init --ssh-key-only`"},
		{"login", "cloudflare: authentication failed on /zones (HTTP 403)"},
		{"login", "cloud: GET https://api.example.com/orgs/acme/members returned status 401"},
		{"permission", "cloud: aws ec2 action DescribeInstances returned status 403"},
		{"permission", "open /srv/facts/db-1.json: permission denied"},
		{"empty", "no .json files"},
		{"other", "parse /srv/facts/db-1.json: unexpected end of JSON input"},
	}
	st := openEmptyStore(t)
	var failed []core.SourceFailure
	for i, r := range reasons {
		failed = append(failed, core.SourceFailure{Kind: core.SourceKindOffline, ID: strconv.Itoa(i), Error: r.text})
	}
	if err := st.ReplaceFailedSources(context.Background(), failed, nil); err != nil {
		t.Fatal(err)
	}
	missed := getHome(t, dashboard.Config{Store: st, Now: func() time.Time { return fixedNow }}).Missed
	if len(missed) != len(reasons) {
		t.Fatalf("%d of %d sources listed", len(missed), len(reasons))
	}
	for i, r := range reasons {
		if missed[i].Why != r.why {
			t.Errorf("%s: %q, want %q", r.text, missed[i].Why, r.why)
		}
		hasCopy("w:" + r.why)
	}
	for _, kind := range []string{
		core.SourceKindTrust, core.SourceKindOffline, core.SourceKindCloudflare, core.SourceKindCloud, core.SourceKindOrg, core.SourceKindIdP,
		cloud.SourceKindIdPSignIns, cloud.SourceKindIdPApps, core.SourceKindK8s, core.SourceKindEastWest, core.SourceKindAD, core.SourceKindIntel, "other",
	} {
		hasCopy("k:" + kind)
	}
	for _, part := range []string{"sudoers", "firewall", "sshd", "containers", "accounts", "packages", "proxy", "dependencies", "files", "repo_paths", "services", "inside", "other"} {
		hasCopy("u:" + part)
	}
}
