package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCheckReadTokenRefusesWriteCapableAndNamesMissingPermissions(t *testing.T) {
	const secret = "cf-secret-token-never-in-output"
	var writePolicies, denyAnalytics, denyAccess bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secret {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprint(w, `{"success":false,"errors":[{"code":10000,"message":"Invalid access token"}]}`)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/user/tokens/verify":
			_, _ = fmt.Fprint(w, `{"success":true,"result":{"id":"tok-1","status":"active"}}`)
		case r.Method == http.MethodGet && r.URL.Path == "/user/tokens/tok-1":
			if writePolicies {
				_, _ = fmt.Fprint(w, `{"success":true,"result":{"id":"tok-1","status":"active","policies":[{"effect":"allow","permission_groups":[{"id":"g1","name":"Zone Read"},{"id":"g2","name":"Zone WAF Write"}]}]}}`)
				return
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, `{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			_, _ = fmt.Fprint(w, `{"success":true,"result":[{"id":"z1","name":"example.org","status":"active","account":{"id":"acct1"},"plan":{"name":"Free Website"}}],"result_info":{"page":1,"total_pages":1}}`)
		case r.Method == http.MethodGet && r.URL.Path == "/zones/z1/dns_records":
			_, _ = fmt.Fprint(w, `{"success":true,"result":[]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/zones/z1/settings/ssl":
			_, _ = fmt.Fprint(w, `{"success":true,"result":{"id":"ssl","value":"strict"}}`)
		case r.Method == http.MethodPost && r.URL.Path == "/graphql":
			if denyAnalytics {
				w.WriteHeader(http.StatusForbidden)
				_, _ = fmt.Fprint(w, `{"data":null,"errors":[{"message":"not authorized"}]}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"data":{"viewer":{"zones":[{"firewallEventsAdaptive":[]}]}},"errors":null}`)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/access/apps"):
			if denyAccess {
				w.WriteHeader(http.StatusForbidden)
				_, _ = fmt.Fprint(w, `{"success":false}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"success":true,"result":[]}`)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Invalid token is refused and never echoed back.
	if _, err := CheckReadToken(context.Background(), srv.URL, "bad-token-xyz", srv.Client()); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("invalid token err = %v, want ErrTokenInvalid", err)
	} else if strings.Contains(err.Error(), "bad-token-xyz") {
		t.Fatalf("error leaked token: %v", err)
	}

	// Write-capable read token is refused when policies are visible.
	writePolicies = true
	if _, err := CheckReadToken(context.Background(), srv.URL, secret, srv.Client()); !errors.Is(err, ErrReadTokenCanWrite) {
		t.Fatalf("write-capable read token err = %v, want ErrReadTokenCanWrite", err)
	}

	// Read-only token with missing analytics + access names both missing permissions and lists zones.
	writePolicies, denyAnalytics, denyAccess = false, true, true
	res, err := CheckReadToken(context.Background(), srv.URL, secret, srv.Client())
	if err != nil {
		t.Fatalf("CheckReadToken: %v", err)
	}
	if len(res.Zones) != 1 || res.Zones[0].ID != "z1" || res.Zones[0].Name != "example.org" || res.Zones[0].Plan != "Free Website" {
		t.Fatalf("zones = %+v", res.Zones)
	}
	if !slices.Equal(res.Missing, []string{"analytics", "access"}) {
		t.Fatalf("missing = %v, want [analytics access]", res.Missing)
	}

	// Full read-only permissions leave Missing empty.
	denyAnalytics, denyAccess = false, false
	res, err = CheckReadToken(context.Background(), srv.URL, secret, srv.Client())
	if err != nil {
		t.Fatalf("CheckReadToken full: %v", err)
	}
	if len(res.Missing) != 0 {
		t.Fatalf("missing = %v, want empty", res.Missing)
	}
}

func TestFetchFirewallEventsStripsQueryAndReportsCap(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Query string `json:"query"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatal(err)
		}
		for _, field := range []string{"clientCountryName", "action", "source", "datetime", "clientRequestPath", "ruleId"} {
			if !strings.Contains(req.Query, field) {
				t.Errorf("GraphQL query missing field %s", field)
			}
		}
		_, _ = fmt.Fprint(w, `{"data":{"viewer":{"zones":[{"firewallEventsAdaptive":[
			{"rayName":"r1","clientIP":"203.0.113.7","clientCountryName":"de","datetime":"2026-12-26T11:30:00Z","action":"block","source":"firewallManaged","clientRequestPath":"/wp-login.php?secret=1","ruleId":"rule-1"},
			{"rayName":"r2","clientIP":"203.0.113.8","clientCountryName":"US","datetime":"2026-12-26T11:20:00Z","action":"managed_challenge","source":"firewallCustom","clientRequestPath":"/admin","ruleId":"rule-2"}
		]}]}},"errors":null}`)
	}))
	defer srv.Close()

	events, capped, err := FetchFirewallEvents(context.Background(), srv.URL, "tok", "z1", now.Add(-time.Hour), now, srv.Client())
	if err != nil || capped || len(events) != 2 {
		t.Fatalf("FetchFirewallEvents = %d events, capped=%v, err=%v", len(events), capped, err)
	}
	if events[0].Country != "DE" || events[0].Path != "/wp-login.php" || events[0].RuleID != "rule-1" {
		t.Fatalf("event[0] = %+v", events[0])
	}
	if strings.Contains(events[0].Path, "secret") {
		t.Fatalf("query string leaked into path: %q", events[0].Path)
	}
}
