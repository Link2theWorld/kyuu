package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/seo"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// siteCoder stands for Claude Code: it calls one tool of KYUU and says that it is done, or ends with fails.
type siteCoder struct{ fails error }

func (siteCoder) Provider() string { return "claude-code" }
func (siteCoder) Model() string    { return "" }
func (c siteCoder) Complete(ctx context.Context, req llm.CompletionRequest) (llm.CompletionResponse, error) {
	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{
		"name": "replace_code", "arguments": map[string]any{"file": "index.html", "old": "Vite App", "new": "Shop"}}})
	call, err := http.NewRequestWithContext(ctx, http.MethodPost, req.Tools.URL, bytes.NewReader(raw))
	if err != nil {
		return llm.CompletionResponse{}, err
	}
	call.Header.Set("Authorization", "Bearer "+req.Tools.Token)
	call.Header.Set("Content-Type", "application/json")
	call.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := http.DefaultClient.Do(call)
	if err != nil {
		return llm.CompletionResponse{}, err
	}
	if c.fails != nil {
		return llm.CompletionResponse{}, errors.Join(c.fails, resp.Body.Close())
	}
	return llm.CompletionResponse{Content: "The title says what the page is."}, resp.Body.Close()
}

func TestAnAIChangesASiteOnlyAfterTheYes(t *testing.T) {
	dir, folder := t.TempDir(), t.TempDir()
	page := filepath.Join(folder, "index.html")
	const before = "<title>Vite App</title>首页"
	if err := os.WriteFile(page, []byte(before), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "kyuu.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	ledger, err := security.OpenLedger(filepath.Join(dir, "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	const site = "shop.example"
	start := func() *siteDesk {
		d := &siteDesk{ctx: t.Context(), st: st, ledger: ledger, dir: filepath.Join(dir, "sites"), now: time.Now, changed: func() {},
			coder: func(string) (llm.Client, error) { return siteCoder{}, nil },
			check: func(context.Context, string) (*seo.Report, error) {
				return &seo.Report{Site: site, At: time.Now().UTC(), Address: "https://shop.example/", Title: "首页 - 阿明木工坊", Items: []seo.Item{{ID: "title_left", State: seo.Now}}}, nil
			}}
		if err := d.load(t.Context()); err != nil {
			t.Fatal(err)
		}
		return d
	}
	now := func() string {
		raw, _ := os.ReadFile(page)
		return string(raw)
	}
	d := start()
	if err := d.CheckSite(site); err != nil {
		t.Fatal(err)
	}
	d.wg.Wait()

	// A folder that does not name the site is likely the wrong one. What stands in every title is no name.
	req := dashboard.SiteFixRequest{Site: site, Folder: folder, Engine: "claude-code", Lang: "en"}
	var coded *dashboard.CodedError
	if err := d.FixSite(t.Context(), req); !errors.As(err, &coded) || coded.Code != dashboard.CodeOtherSite {
		t.Fatalf("err = %v, want %s", err, dashboard.CodeOtherSite)
	}
	req.Sure = true
	if err := d.FixSite(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	d.wg.Wait()
	work, err := d.Work(site)
	if err != nil || work.Fix == nil || work.Fix.State != dashboard.FixReady || len(work.Changes) != 1 {
		t.Fatalf("work = %+v, %v", work, err)
	}
	if now() != before {
		t.Fatal("the folder changed before the yes")
	}
	// The changes wait through a restart, and only what the person saw is written.
	d.Close()
	d = start()
	if work, err = d.Work(site); err != nil || len(work.Changes) != 1 || work.Seal == "" {
		t.Fatalf("after a restart %+v, %v", work, err)
	}
	for _, c := range []struct {
		seal  string
		files []string
	}{{"", []string{"index.html"}}, {"other", []string{"index.html"}}, {work.Seal, nil}, {work.Seal, []string{"index.html", "more.html"}}} {
		if err := d.ApplySite(t.Context(), site, c.seal, c.files, "me"); err == nil || now() != before {
			t.Fatalf("%+v: applied %v, page %q", c, err, now())
		}
	}
	if err := d.ApplySite(t.Context(), site, work.Seal, []string{"index.html"}, "me"); err != nil || now() != "<title>Shop</title>首页" {
		t.Fatalf("applied %v, page %q", err, now())
	}

	// The way back is there after a restart too.
	d.Close()
	d = start()
	if err := d.UndoSite(t.Context(), site, "me"); err != nil || now() != before {
		t.Fatalf("undone %v, page %q", err, now())
	}

	// What an AI did before it broke off is there to look at, and says so, also after a restart.
	d.coder = func(string) (llm.Client, error) { return siteCoder{errors.New("used up")}, nil }
	if err := d.FixSite(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	d.wg.Wait()
	d.Close()
	d = start()
	if work, err = d.Work(site); err != nil || work.Fix.State != dashboard.FixReady || work.Fix.Why != "ai" || len(work.Changes) != 1 {
		t.Fatalf("broken off %+v, %v", work.Fix, err)
	}
	if err := d.DropSite(site); err != nil || d.Sites()[site].Fix != nil || now() != before {
		t.Fatalf("dropped %v, page %q", err, now())
	}
	d.Close()
}
