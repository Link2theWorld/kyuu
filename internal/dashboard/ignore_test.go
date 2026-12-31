package dashboard_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/dashboard"
)

// An ignored alert leaves the list, never without a record of who did it, and comes back when it is restored. One that is
// meant to be so cannot be ignored for good.
func TestIgnoringAnAlertIsRecorded(t *testing.T) {
	srv, ledger := newChatServer(t, &stubChat{})
	post := func(path, body string, want int) (home dashboard.HomeResponse) {
		t.Helper()
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, postConsole(path, body))
		if rec.Code != want {
			t.Fatalf("POST %s %s = %d, want %d (%s)", path, body, rec.Code, want, rec.Body.String())
		}
		if rec.Code == http.StatusOK {
			if err := json.Unmarshal(rec.Body.Bytes(), &home); err != nil {
				t.Fatal(err)
			}
		}
		return home
	}
	const id = "7f3e2a91"
	has := func(alerts []dashboard.HomeAlert) (n int) {
		for _, a := range alerts {
			if a.ID == id {
				n++
			}
		}
		return n
	}
	post("/api/v1/alerts/ignore", `{"ids":["`+id+`"],"reason":"meant","days":0}`, http.StatusBadRequest)
	post("/api/v1/alerts/ignore", `{"ids":["`+id+`"],"days":7}`, http.StatusBadRequest)
	post("/api/v1/alerts/ignore", `{"ids":["ffffffff"],"reason":"false","days":0}`, http.StatusNotFound)
	if entries, err := ledger.List(); err != nil || len(entries) != 0 {
		t.Fatalf("refused requests left %d entries (%v)", len(entries), err)
	}
	home := post("/api/v1/alerts/ignore", `{"ids":["`+id+`"],"reason":"meant","days":7}`, http.StatusOK)
	if has(home.Alerts) != 0 || len(home.Ignored) != 1 || home.Ignored[0].ID != id || home.Ignored[0].Until == "" || home.Ignored[0].False {
		t.Errorf("ignored: %d alerts have it, %+v", has(home.Alerts), home.Ignored)
	}
	if home = post("/api/v1/alerts/restore", `{"ids":["`+id+`"]}`, http.StatusOK); has(home.Alerts) != 1 || len(home.Ignored) != 0 {
		t.Errorf("restored: %d alerts have it, %+v", has(home.Alerts), home.Ignored)
	}
	entries, err := ledger.List()
	if err != nil {
		t.Fatal(err)
	}
	var did []string
	for _, e := range entries {
		did = append(did, e.Action+" "+e.Target+" "+e.Actor)
	}
	if got, want := strings.Join(did, ", "), "finding.accept "+id+" web:loopback, finding.restore "+id+" web:loopback"; got != want {
		t.Errorf("the ledger has %q, want %q", got, want)
	}
}
