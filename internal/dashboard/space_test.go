package dashboard_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/security"
)

// spaceDesk is asked for nothing else.
type spaceDesk struct {
	dashboard.UpkeepDesk
	asked int
}

func (d *spaceDesk) UpkeepState() dashboard.HomeUpkeep {
	return dashboard.HomeUpkeep{RetentionDays: 90}
}
func (d *spaceDesk) Space(context.Context) (dashboard.SpaceUse, error) {
	d.asked++
	return dashboard.SpaceUse{}, nil
}
func (d *spaceDesk) Clean(context.Context, string) (dashboard.Cleaned, error) {
	d.asked++
	return dashboard.Cleaned{}, nil
}
func (d *spaceDesk) WouldForget(context.Context, int) (dashboard.OldRecords, error) {
	d.asked++
	return dashboard.OldRecords{}, nil
}
func (d *spaceDesk) Retain(context.Context, int, bool) (dashboard.OldRecords, error) {
	d.asked++
	return dashboard.OldRecords{}, nil
}

func (d *spaceDesk) SetDigest(context.Context, dashboard.DigestRequest) error {
	d.asked++
	return nil
}
func (d *spaceDesk) Digests(context.Context) (dashboard.DigestView, error) {
	d.asked++
	return dashboard.DigestView{}, nil
}
func (d *spaceDesk) TryDigest(context.Context) error {
	d.asked++
	return nil
}

// Who signs in from another computer sees no sizes and no summaries, deletes nothing and has nothing sent.
func TestSpaceIsForThisComputer(t *testing.T) {
	const token = "a-long-access-token-for-this-test"
	ledger, err := security.OpenLedger(filepath.Join(t.TempDir(), "audit_ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	desk := &spaceDesk{}
	srv, err := dashboard.NewServer(dashboard.Config{
		Store: openEmptyStore(t), Ledger: ledger, AppConfig: &core.Config{}, AuthToken: token, EnableInteractive: true,
		Console: &stubConsoleController{}, Chat: &stubChat{}, Upkeep: desk,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, ask := range []struct{ method, what, body string }{
		{http.MethodGet, "space", ""}, {http.MethodPost, "clean", "{}"}, {http.MethodPost, "clean", `{"before":"20261220-101500"}`},
		{http.MethodPost, "retention", `{"days":30}`}, {http.MethodPost, "retention", `{"days":30,"sure":true}`}, {http.MethodPost, "retention", `{"days":365}`},
		{http.MethodGet, "digests", ""}, {http.MethodPost, "digest", `{"morning":8,"send":true,"ai":true}`}, {http.MethodPost, "digest/try", "{}"},
	} {
		send := func(from string) int {
			r := httptest.NewRequest(ask.method, "http://127.0.0.1:8787/api/v1/upkeep/"+ask.what, strings.NewReader(ask.body))
			r.RemoteAddr = from
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", "http://127.0.0.1:8787")
			r.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, r)
			return rec.Code
		}
		desk.asked = 0
		if code := send("198.51.100.9:4444"); code != http.StatusForbidden && code != http.StatusNotFound || desk.asked != 0 {
			t.Errorf("%s %s from another computer = %d, asked %d times", ask.what, ask.body, code, desk.asked)
		}
		if code := send("127.0.0.1:4444"); code != http.StatusOK || desk.asked != 1 {
			t.Errorf("%s %s from this one = %d, asked %d times", ask.what, ask.body, code, desk.asked)
		}
	}
}
