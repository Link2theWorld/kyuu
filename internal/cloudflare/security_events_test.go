package cloudflare

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

// A page holds 1,000 events. KYUU reads on where it ended, counts no event twice, and says when it did not get to the end.
func TestSecurityEventPages(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		events, perSecond int
		want              int
		partly            string
	}{
		"three pages":               {events: 2500, perSecond: 7, want: 2500},
		"more than KYUU reads":      {events: 12000, perSecond: 10, want: 9910, partly: "too many"},
		"one second, over a page":   {events: 1200, perSecond: 1200, want: 1000, partly: "too many"},
		"one page that is not full": {events: 999, perSecond: 1, want: 999},
	} {
		t.Run(name, func(t *testing.T) {
			at := func(i int) time.Time { return now.Add(-time.Duration(i/tc.perSecond) * time.Second) }
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct {
					Variables struct{ Filter map[string]time.Time }
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Error(err)
				}
				var page []string
				for i := 0; i < tc.events && len(page) < 1000; i++ {
					if at(i).After(req.Variables.Filter["datetime_leq"]) || at(i).Before(req.Variables.Filter["datetime_geq"]) {
						continue
					}
					page = append(page, fmt.Sprintf(`{"clientIP":"203.0.113.7","datetime":%q,"action":"block","source":"waf","rayName":"ray%d"}`, at(i).Format(time.RFC3339), i))
				}
				fmt.Fprintf(w, `{"data":{"viewer":{"zones":[{"firewallEventsAdaptive":[%s]}]}},"errors":null}`, strings.Join(page, ","))
			}))
			defer server.Close()
			vault, err := security.OpenVault(filepath.Join(t.TempDir(), "vault"), "test vault passphrase")
			if err != nil {
				t.Fatal(err)
			}
			if err := vault.Set("cf-read", "readonly-fixture"); err != nil {
				t.Fatal(err)
			}
			c, err := NewSecurityEventsCollector(ExposureConfig{BaseURL: server.URL, ZoneIDs: []string{"zone"}, HTTPClient: server.Client(), ReadOnlyTokenVaultRef: "cf-read"},
				vault, func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			facts, err := c.Collect(context.Background(), core.TargetConfig{ID: "edge"})
			if len(facts) != tc.want || (err == nil) != (tc.partly == "") || err != nil && !strings.Contains(err.Error(), tc.partly) {
				t.Fatalf("%d events, %v", len(facts), err)
			}
		})
	}
}
