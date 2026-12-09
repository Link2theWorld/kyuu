package app

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/identity"
)

// githubKeysAt points the GitHub keys collector at baseURL.
func githubKeysAt(baseURL string) func(*core.Registry) error {
	return func(reg *core.Registry) error {
		col, _ := reg.Collector(identity.CollectorIDGitHubKeys)
		ghc, ok := col.(*identity.GitHubKeysCollector)
		if !ok {
			return fmt.Errorf("github keys collector is %T", col)
		}
		ghc.BaseURL = baseURL
		return nil
	}
}

func TestRunAuditKeepsTrustFindingsWhenGitHubKeysFail(t *testing.T) {
	const aliceKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKyuuTrustedAdminAliceKey0000000000000000001 alice@workstation"
	var status atomic.Int32
	status.Store(http.StatusOK)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if code := int(status.Load()); code != http.StatusOK {
			http.Error(w, "upstream unavailable", code)
			return
		}
		if r.URL.Path != "/alice.keys" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(aliceKey + "\n"))
	}))
	defer srv.Close()

	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	cfg.Trust.GitHubUsers = []string{"alice"}
	savePartialAuditConfig(t, cfgPath, &cfg)
	var out bytes.Buffer
	g := partialAuditGlobals(cfgPath, &out)
	g.ExtraPlugins = githubKeysAt(srv.URL)

	trustRule := map[string]bool{identity.RuleOrphanSSHKey: true, identity.RuleOrphanSSHKeyPrivileged: true, identity.RuleNoTrustBaseline: true}
	rep1, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true, Quiet: true})
	if err != nil {
		t.Fatalf("round 1: %v", err)
	}
	round1 := make(map[string]core.Finding)
	for _, f := range rep1.Findings {
		if !trustRule[f.RuleID] {
			continue
		}
		if f.RuleID == identity.RuleNoTrustBaseline || f.Asset.Name == "alice" {
			t.Fatalf("round 1: alice's GitHub key not trusted: %s", f.Title)
		}
		round1[f.Fingerprint] = f
	}
	if len(round1) == 0 {
		t.Fatal("round 1: no orphan key finding on host-01")
	}

	for _, tc := range []struct {
		name string
		down func()
		want string
	}{
		{"HTTP 500", func() { status.Store(http.StatusInternalServerError) }, "identity: github keys: alice: HTTP 500"},
		{"connection refused", srv.Close, "identity: github keys: alice: dial tcp "},
	} {
		tc.down()
		out.Reset()
		rep, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true})
		requirePartial(t, rep, err)
		if len(rep.FailedSources) != 1 {
			t.Fatalf("%s: failed sources %+v", tc.name, rep.FailedSources)
		}
		fail := rep.FailedSources[0]
		if fail.Kind != core.SourceKindTrust || fail.Collector != identity.CollectorIDGitHubKeys || !strings.HasPrefix(fail.Error, tc.want) {
			t.Fatalf("%s: failed source %+v", tc.name, fail)
		}
		if line := " Source failed · trusted keys · " + tc.want; !strings.Contains(out.String(), line) {
			t.Fatalf("%s: summary misses %q:\n%s", tc.name, line, out.String())
		}
		for fp, f := range storedFindings(t, cfg.Storage.DBPath) {
			if !trustRule[f.RuleID] {
				continue
			}
			was, ok := round1[fp]
			if !ok {
				t.Errorf("%s: stored %s %q", tc.name, f.RuleID, f.Title)
				continue
			}
			if f.Status != was.Status {
				t.Errorf("%s: %q status %s, was %s", tc.name, f.Title, f.Status, was.Status)
			}
		}
	}
}

func TestRunEgressSkipsGitHubKeys(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "upstream unavailable", http.StatusInternalServerError)
	}))
	defer srv.Close()

	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	cfg.Trust.GitHubUsers = []string{"alice"}
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, io.Discard)
	g.ExtraPlugins = githubKeysAt(srv.URL)

	if _, err := RunEgress(context.Background(), g, EgressOptions{OutputDir: filepath.Join(t.TempDir(), "egress"), Quiet: true}); err != nil {
		t.Fatalf("RunEgress: %v", err)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("egress fetched GitHub keys %d times", n)
	}
}
