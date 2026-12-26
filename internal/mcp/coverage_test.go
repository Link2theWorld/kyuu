package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// A model that reads an answer must be able to tell "nothing found" from "nothing read".
func TestMCPAnswersSayWhatTheLastAuditMissed(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv, err := NewServer(Config{ReadDB: st})
	if err != nil {
		t.Fatal(err)
	}
	coverage := func(tool, args string) MCPCoverageView {
		t.Helper()
		raw, err := srv.HandleJSONRPC(ctx, fmt.Appendf(nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, tool, args))
		if err != nil {
			t.Fatal(err)
		}
		for _, private := range []string{"web-1", "web-2", "203.0.113.7", "/srv/keys"} {
			if strings.Contains(string(raw), private) {
				t.Errorf("%s leaked %s: %s", tool, private, raw)
			}
		}
		var resp struct {
			Result CallToolResult `json:"result"`
		}
		if err := json.Unmarshal(raw, &resp); err != nil || len(resp.Result.Content) != 1 {
			t.Fatalf("%s: %v %s", tool, err, raw)
		}
		var answer struct {
			Coverage *MCPCoverageView `json:"coverage"`
		}
		if err := json.Unmarshal([]byte(resp.Result.Content[0].Text), &answer); err != nil || answer.Coverage == nil {
			t.Fatalf("%s: no coverage in %s", tool, raw)
		}
		return *answer.Coverage
	}
	tools := map[string]string{
		ToolListFindings:   `{}`,
		ToolZeroTrustScore: `{}`,
		ToolEgressSummary:  `{}`,
		ToolAssetGraph:     `{}`,
		ToolAsk:            `{"query":"critical findings"}`,
	}

	for tool, args := range tools {
		if cov := coverage(tool, args); cov.Audited {
			t.Errorf("%s before the first audit: %+v", tool, cov)
		}
	}

	facts := []core.Fact{
		core.NewFact("ssh", "web-1", "host.meta", "meta", map[string]any{core.HostMetaUnread: []string{"firewall: needs root"}}),
	}
	if _, err := st.UpsertFacts(ctx, facts); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceFailedSources(ctx, []core.SourceFailure{{
		Kind: core.SourceKindTarget, ID: "web-2", Collector: "ssh", Error: "dial tcp 203.0.113.7:22: connection refused, key /srv/keys/web-2",
	}}, []string{"web-1"}); err != nil {
		t.Fatal(err)
	}

	for tool, args := range tools {
		cov := coverage(tool, args)
		if !cov.Audited || len(cov.FailedSources) != 1 || !strings.Contains(cov.FailedSources[0].Error, "connection refused") {
			t.Errorf("%s: %+v", tool, cov)
		}
		notRead := []string{"firewall: needs root"}
		if tool == ToolEgressSummary {
			notRead = append(notRead, "outbound traffic")
		}
		var got []string
		for _, u := range cov.NotRead {
			got = append(got, u.Part)
		}
		if strings.Join(got, "|") != strings.Join(notRead, "|") {
			t.Errorf("%s: not read %q, want %q", tool, got, notRead)
		}
	}

	for host, want := range map[string]string{"web-1": "", "web-2": "connection refused", "web-9": "no audit results"} {
		for _, tool := range []string{ToolListFindings, ToolZeroTrustScore, ToolEgressSummary, ToolAssetGraph} {
			cov := coverage(tool, fmt.Sprintf(`{"host":%q}`, host))
			if want == "" && len(cov.FailedSources) != 0 || want != "" && (len(cov.FailedSources) != 1 || !strings.Contains(cov.FailedSources[0].Error, want)) {
				t.Errorf("%s about %s: %+v", tool, host, cov)
			}
		}
	}
}

func TestMCPScoreLeavesOutStaleHosts(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv, err := NewServer(Config{ReadDB: st})
	if err != nil {
		t.Fatal(err)
	}
	score := func(args string) string {
		t.Helper()
		raw, err := srv.HandleJSONRPC(ctx, fmt.Appendf(nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, ToolZeroTrustScore, args))
		if err != nil {
			t.Fatal(err)
		}
		var resp struct {
			Result CallToolResult `json:"result"`
		}
		if err := json.Unmarshal(raw, &resp); err != nil || len(resp.Result.Content) != 1 {
			t.Fatalf("%v %s", err, raw)
		}
		var answer struct {
			ZeroTrust MCPZeroTrustView `json:"zero_trust"`
		}
		if err := json.Unmarshal([]byte(resp.Result.Content[0].Text), &answer); err != nil {
			t.Fatal(err)
		}
		return answer.ZeroTrust.ScoreSummary
	}

	if _, err := st.UpsertFacts(ctx, []core.Fact{
		core.NewFact("ssh", "web-1", "host.meta", "meta", map[string]any{"hostname": "web-1"}),
		core.NewFact("ssh", "web-1", "host.user", "root", map[string]any{"username": "root", "uid": 0}),
	}); err != nil {
		t.Fatal(err)
	}
	if got := score(`{}`); !strings.Contains(got, "/100") {
		t.Fatalf("score %s for a host that was read", got)
	}
	lost := core.SourceFailure{Kind: core.SourceKindTarget, ID: "web-1", Collector: "ssh", Error: "connection refused"}
	if err := st.ReplaceFailedSources(ctx, []core.SourceFailure{lost}, nil); err != nil {
		t.Fatal(err)
	}
	for _, args := range []string{`{}`, `{"host":"web-1"}`} {
		if got := score(args); !strings.HasPrefix(got, "N/A") {
			t.Errorf("%s: score %s after an audit that read nothing", args, got)
		}
	}
}
