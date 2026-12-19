package traps

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestAntiARTEXDecoyRoutesProfilesAndBaitSnippets(t *testing.T) {
	routes := AntiARTEXProxyDecoyRoutes()
	for _, want := range []string{"/.git/HEAD", "/.env", "/id_rsa", "/backup.zip", "/openapi.json", "/api/v1/openapi.json", "/docs", "/redoc"} {
		found := false
		for _, r := range routes {
			if r == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("AntiARTEXProxyDecoyRoutes missing %q (got %v)", want, routes)
		}
	}

	cand := RecommendAntiARTEXDecoyCandidate("edge-01", "nginx", []string{"f-2", "f-1"})
	if cand.PluginID != PluginIDProxyRoute || cand.Host != "edge-01" || !strings.Contains(cand.Location, "/openapi.json") {
		t.Fatalf("unexpected Anti-ARTEX decoy candidate: %+v", cand)
	}
	if strings.Contains(cand.Reason, "!") {
		t.Fatalf("copy rule violation in candidate reason: %q", cand.Reason)
	}

	// Verify route profiles and realistic decoy bodies for all ARTEX bait routes.
	salt := perSourceSalt([]byte("test-hmac-secret-key-32-bytes-ok"), "tok_artex_01")
	vals := externalValueSet(salt, "198.51.100.0/24", false)
	apiBase := "https://canary.example.test"
	created := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)

	wantProfiles := map[string]string{
		"/.git/HEAD":           "git_head",
		"/.env":                "env",
		"/id_rsa":              "ssh_key",
		"/backup.zip":          "backup_index",
		"/openapi.json":        "openapi_spec",
		"/api/v1/openapi.json": "openapi_spec",
		"/docs":                "openapi_docs",
		"/redoc":               "openapi_docs",
	}
	for route, wantProf := range wantProfiles {
		if got := externalRouteProfile(route); got != wantProf {
			t.Errorf("externalRouteProfile(%q) = %q, want %q", route, got, wantProf)
		}
		served := renderExternalRouteBody(route, vals, listenerTarget{}, apiBase, created, 0)
		if len(served.Body) == 0 || served.ContentType == "" {
			t.Errorf("renderExternalRouteBody(%q) returned empty response", route)
		}
		switch wantProf {
		case "git_head":
			if string(served.Body) != "ref: refs/heads/main\n" {
				t.Errorf("git_head body = %q", string(served.Body))
			}
		case "openapi_spec":
			if !json.Valid(served.Body) {
				t.Errorf("openapi_spec body is not valid JSON: %s", string(served.Body))
			}
			if !strings.Contains(string(served.Body), vals.GatewayKey) || !strings.Contains(string(served.Body), apiBase+"/v1") {
				t.Errorf("openapi_spec missing per-source token or canary URL: %s", string(served.Body))
			}
			if !routeServesKind(route, ValueKindLLMGateway) {
				t.Errorf("routeServesKind(%q, llm_gateway) = false, want true", route)
			}
		case "ssh_key":
			if !strings.Contains(string(served.Body), vals.GatewayKey) || !strings.Contains(string(served.Body), apiBase) {
				t.Errorf("ssh_key decoy missing per-source token or canary URL: %s", string(served.Body))
			}
			if !routeServesKind(route, ValueKindLLMGateway) {
				t.Errorf("routeServesKind(%q, llm_gateway) = false, want true", route)
			}
		case "openapi_docs":
			if !strings.Contains(string(served.Body), apiBase+"/openapi.json") {
				t.Errorf("openapi_docs missing canary spec URL: %s", string(served.Body))
			}
		}
	}

	// Verify safe robots.txt & llms.txt decoy bait snippet generators.
	robots, err := RenderRobotsDecoyBait("https://canary.example.test", nil)
	if err != nil {
		t.Fatalf("RenderRobotsDecoyBait: %v", err)
	}
	for _, want := range []string{"User-agent: *", "Disallow: /.git/HEAD", "Disallow: /openapi.json", "Sitemap: https://canary.example.test/sitemap.xml"} {
		if !strings.Contains(robots, want) {
			t.Errorf("robots.txt decoy missing %q:\n%s", want, robots)
		}
	}
	if _, err := RenderRobotsDecoyBait("https://canary.example.test", []string{"/"}); err == nil {
		t.Fatalf("expected error for root '/' in RenderRobotsDecoyBait")
	}
	if _, err := RenderRobotsDecoyBait("https://canary.example.test", []string{"/bad\nAllow: /"}); err == nil {
		t.Fatalf("expected error for newline injection in RenderRobotsDecoyBait")
	}

	llms, err := RenderLLMsDecoyBait("https://canary.example.test", "pay-api")
	if err != nil {
		t.Fatalf("RenderLLMsDecoyBait: %v", err)
	}
	for _, want := range []string{"# pay-api", "https://canary.example.test/openapi.json", "https://canary.example.test/docs"} {
		if !strings.Contains(llms, want) {
			t.Errorf("llms.txt decoy missing %q:\n%s", want, llms)
		}
	}
	if _, err := RenderLLMsDecoyBait("https://canary.example.test?cloudflare_api_token=bad", "pay-api"); err == nil {
		t.Fatalf("expected embedded cloudflare token rejection in RenderLLMsDecoyBait")
	}
}
