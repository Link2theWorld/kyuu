package identity_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/identity"
)

func TestGitHubKeysCollectorReportsFailedFetches(t *testing.T) {
	aliceKeyLine, _ := generateTestEd25519PubKey(t, "alice@laptop")
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/alice.keys" {
			_, _ = w.Write([]byte(aliceKeyLine + "\n"))
			return
		}
		http.Error(w, "upstream unavailable", http.StatusInternalServerError)
	}))
	defer srv.Close()

	closed := httptest.NewServer(http.NotFoundHandler())
	closedURL := closed.URL
	closed.Close()

	trust := core.TrustConfig{
		GitHubUsers:               []string{"alice", "bob"},
		TrustedSSHKeyFingerprints: []string{"SHA256:ExplicitFixtureFingerprint001"},
	}
	for _, tc := range []struct {
		name    string
		baseURL string
		want    []string
	}{
		{"HTTP 500", srv.URL, []string{"identity: github keys: bob: HTTP 500"}},
		{"connection refused", closedURL + "/mirror?access_token=kyuu-test-token", []string{
			"identity: github keys: alice: ", "; bob: ", "connection refused",
		}},
	} {
		col := identity.NewGitHubKeysCollector(trust, nil)
		col.BaseURL = tc.baseURL
		facts, err := col.Collect(context.Background(), core.TargetConfig{ID: "global"})
		if err == nil || facts != nil {
			t.Fatalf("%s: facts %d, err %v", tc.name, len(facts), err)
		}
		msg := err.Error()
		for _, want := range tc.want {
			if !strings.Contains(msg, want) {
				t.Errorf("%s: error %q misses %q", tc.name, msg, want)
			}
		}
		for _, leak := range []string{"http://", "/mirror", ".keys", "?", "access_token", "kyuu-test-token"} {
			if strings.Contains(msg, leak) {
				t.Errorf("%s: error %q carries %q", tc.name, msg, leak)
			}
		}
	}

	// Offline skips the fetch and keeps the configured keys.
	before := hits.Load()
	col := identity.NewGitHubKeysCollector(trust, nil)
	col.BaseURL = srv.URL
	col.Offline = true
	facts, err := col.Collect(context.Background(), core.TargetConfig{ID: "global"})
	if err != nil || len(facts) != 1 || facts[0].Data["fingerprint"] != "SHA256:ExplicitFixtureFingerprint001" {
		t.Fatalf("offline: facts %+v, err %v", facts, err)
	}
	if hits.Load() != before {
		t.Fatal("offline collector fetched GitHub keys")
	}
}
