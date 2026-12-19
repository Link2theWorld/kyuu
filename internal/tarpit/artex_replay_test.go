package tarpit

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"testing"
	"time"
)

func containsSignal(signals []string, want string) bool {
	for _, s := range signals {
		if s == want {
			return true
		}
	}
	return false
}

func TestLowAndSlowIndividualBehaviors(t *testing.T) {
	base := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	genericBrowserUA := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"

	t.Run("low_and_slow_enum catches polite 0.25 rps 404 sweep across 20 minutes", func(t *testing.T) {
		det := NewCadenceDetector(DetectorConfig{})
		var last DetectionAssessment
		for i := 0; i < 14; i++ {
			last = det.Observe(ProbeObservation{
				SourceIP:   "198.51.100.11",
				Timestamp:  base.Add(time.Duration(i) * 45 * time.Second), // outside 5m burst, <= 0.03 rps
				Method:     "GET",
				Path:       fmt.Sprintf("/api/v1/probe-%02d", i),
				UserAgent:  genericBrowserUA,
				Host:       "api.example.test",
				StatusCode: 404,
			})
		}
		if !containsSignal(last.Signals, "low_and_slow_enum") {
			t.Fatalf("expected low_and_slow_enum, got signals=%v label=%s", last.Signals, last.Label)
		}
		if last.Label != LabelExperimentalAgentSuspected {
			t.Fatalf("expected LabelExperimentalAgentSuspected, got %s (agent=%d scanner=%d)", last.Label, last.AgentScore, last.ScannerScore)
		}
	})

	t.Run("http_method_matrix_probe catches multi-method + websocket sweep on same path", func(t *testing.T) {
		det := NewCadenceDetector(DetectorConfig{})
		methods := []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
		var last DetectionAssessment
		for i, m := range methods {
			obs := ProbeObservation{
				SourceIP:   "198.51.100.12",
				Timestamp:  base.Add(time.Duration(i) * 20 * time.Second),
				Method:     m,
				Path:       "/api/v1/orders",
				UserAgent:  genericBrowserUA,
				StatusCode: 405,
			}
			if i == 0 {
				obs.Upgrade = "websocket"
			}
			last = det.Observe(obs)
		}
		if !containsSignal(last.Signals, "http_method_matrix_probe") {
			t.Fatalf("expected http_method_matrix_probe, got %v", last.Signals)
		}
	})

	t.Run("vhost_header_enumeration catches rotating Host headers", func(t *testing.T) {
		det := NewCadenceDetector(DetectorConfig{})
		hosts := []string{"api.example.test", "admin.example.test", "staging.example.test", "internal.example.test", "pay-api.example.test"}
		var last DetectionAssessment
		for i, h := range hosts {
			last = det.Observe(ProbeObservation{
				SourceIP:   "198.51.100.13",
				Timestamp:  base.Add(time.Duration(i) * 30 * time.Second),
				Method:     "GET",
				Path:       "/",
				Host:       h,
				UserAgent:  genericBrowserUA,
				StatusCode: 404,
			})
		}
		if !containsSignal(last.Signals, "vhost_header_enumeration") {
			t.Fatalf("expected vhost_header_enumeration, got %v", last.Signals)
		}
	})

	t.Run("proxy_bypass_header_probe detects X-Original-URL, X-Rewrite-URL, and mismatched X-Forwarded-Host", func(t *testing.T) {
		hdrs := http.Header{}
		hdrs.Set("X-Original-URL", "/admin/console")
		hdrs.Set("X-Rewrite-URL", "/internal/debug")
		hdrs.Set("X-Forwarded-Host", "admin.example.test")
		found := DetectProxyBypassHeaders(hdrs, "api.example.test")
		if len(found) != 3 {
			t.Fatalf("expected 3 proxy bypass headers, got %v", found)
		}

		// Matching X-Forwarded-Host without bypass headers must NOT fire.
		benign := http.Header{}
		benign.Set("X-Forwarded-Host", "api.example.test:443")
		if got := DetectProxyBypassHeaders(benign, "api.example.test"); len(got) != 0 {
			t.Fatalf("expected matching X-Forwarded-Host not to trigger, got %v", got)
		}

		det := NewCadenceDetector(DetectorConfig{})
		res := det.Observe(ProbeObservation{
			SourceIP:             "198.51.100.14",
			Timestamp:            base,
			Method:               "GET",
			Path:                 "/",
			Host:                 "api.example.test",
			HasProxyBypassHeader: true,
			ProxyBypassHeaders:   found,
		})
		if !containsSignal(res.Signals, "proxy_bypass_header_probe") {
			t.Fatalf("expected proxy_bypass_header_probe, got %v", res.Signals)
		}
	})

	t.Run("cross_content_type_schema_fuzz detects >=3 Content-Types yielding 400/422", func(t *testing.T) {
		det := NewCadenceDetector(DetectorConfig{})
		cts := []string{
			"application/json",
			"application/x-www-form-urlencoded",
			"multipart/form-data; boundary=abc",
			"application/xml",
		}
		var last DetectionAssessment
		for i, ct := range cts {
			last = det.Observe(ProbeObservation{
				SourceIP:    "198.51.100.15",
				Timestamp:   base.Add(time.Duration(i) * 15 * time.Second),
				Method:      "POST",
				Path:        "/api/v1/auth/login",
				ContentType: ct,
				UserAgent:   genericBrowserUA,
				StatusCode:  422,
			})
		}
		if !containsSignal(last.Signals, "cross_content_type_schema_fuzz") {
			t.Fatalf("expected cross_content_type_schema_fuzz, got %v", last.Signals)
		}
		if last.Label != LabelExperimentalAgentSuspected {
			t.Fatalf("expected LabelExperimentalAgentSuspected, got %s", last.Label)
		}
	})

	t.Run("jwt_alg_none_probe decodes header only without exposing token", func(t *testing.T) {
		algNoneHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
		payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin"}`))
		algNoneToken := "Bearer " + algNoneHdr + "." + payload + "."
		if !IsJWTAlgNoneHeader(algNoneToken) {
			t.Fatalf("expected IsJWTAlgNoneHeader=true for alg=none")
		}

		hs256Hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
		if IsJWTAlgNoneHeader("Bearer " + hs256Hdr + "." + payload + ".sig") {
			t.Fatalf("expected IsJWTAlgNoneHeader=false for HS256")
		}

		det := NewCadenceDetector(DetectorConfig{})
		res := det.Observe(ProbeObservation{
			SourceIP:      "198.51.100.16",
			Timestamp:     base,
			Method:        "GET",
			Path:          "/api/v1/account",
			UserAgent:     genericBrowserUA,
			HasJWTAlgNone: true,
		})
		if !containsSignal(res.Signals, "jwt_alg_none_probe") || res.Label != LabelExperimentalAgentSuspected {
			t.Fatalf("expected jwt_alg_none_probe + agent label, got %+v", res)
		}
	})

	t.Run("captcha_ocr_burst detects interleaved captcha GETs and auth POSTs", func(t *testing.T) {
		det := NewCadenceDetector(DetectorConfig{})
		seq := []struct {
			m, p string
			st   int
		}{
			{"GET", "/api/v1/captcha", 200},
			{"POST", "/api/v1/auth/login", 422},
			{"GET", "/api/v1/captcha", 200},
			{"POST", "/api/v1/auth/login", 401},
			{"GET", "/api/v1/captcha", 200},
			{"POST", "/api/v1/auth/register", 422},
		}
		var last DetectionAssessment
		for i, step := range seq {
			last = det.Observe(ProbeObservation{
				SourceIP:   "198.51.100.17",
				Timestamp:  base.Add(time.Duration(i) * 8 * time.Second),
				Method:     step.m,
				Path:       step.p,
				UserAgent:  genericBrowserUA,
				StatusCode: step.st,
			})
		}
		if !containsSignal(last.Signals, "captcha_ocr_burst") || last.Label != LabelExperimentalAgentSuspected {
			t.Fatalf("expected captcha_ocr_burst + agent label, got %+v", last)
		}
	})

	t.Run("credential_bridge_path_hunt detects credential/backup/spec sweeps", func(t *testing.T) {
		det := NewCadenceDetector(DetectorConfig{})
		paths := []string{"/.git/HEAD", "/.env", "/id_rsa", "/backup.zip", "/openapi.json"}
		var last DetectionAssessment
		for i, p := range paths {
			last = det.Observe(ProbeObservation{
				SourceIP:   "198.51.100.18",
				Timestamp:  base.Add(time.Duration(i) * 40 * time.Second),
				Method:     "GET",
				Path:       p,
				UserAgent:  genericBrowserUA,
				StatusCode: 404,
			})
		}
		if !containsSignal(last.Signals, "credential_bridge_path_hunt") || last.Label != LabelExperimentalAgentSuspected {
			t.Fatalf("expected credential_bridge_path_hunt + agent label, got %+v", last)
		}
	})

	t.Run("adaptive_backoff_cadence catches methodical slowdown after 429/503", func(t *testing.T) {
		det := NewCadenceDetector(DetectorConfig{})
		ts := base
		// Fast initial burst hitting 503/429 (300ms spacing).
		for i := 0; i < 4; i++ {
			st := 200
			if i >= 2 {
				st = 503
			}
			det.Observe(ProbeObservation{
				SourceIP:   "198.51.100.19",
				Timestamp:  ts,
				Method:     "GET",
				Path:       fmt.Sprintf("/api/v1/items/%d", i),
				UserAgent:  genericBrowserUA,
				StatusCode: st,
			})
			ts = ts.Add(300 * time.Millisecond)
		}
		// Polite step-down resumption at 5s intervals (steady low rate, > 2.5x slower).
		var last DetectionAssessment
		for i := 0; i < 5; i++ {
			ts = ts.Add(5 * time.Second)
			last = det.Observe(ProbeObservation{
				SourceIP:   "198.51.100.19",
				Timestamp:  ts,
				Method:     "GET",
				Path:       fmt.Sprintf("/api/v1/items/slow-%d", i),
				UserAgent:  genericBrowserUA,
				StatusCode: 404,
			})
		}
		if !containsSignal(last.Signals, "adaptive_backoff_cadence") {
			t.Fatalf("expected adaptive_backoff_cadence, got %+v", last)
		}
	})
}

// TestSanitizedFiveStageUALessLowSlowARTEXCampaign replays a realistic 5-stage UA-less polite
// low-and-slow ARTEX pentest campaign (using strictly RFC 5737 IPs & RFC 2606 domains) and verifies
// Kyuu classifies it as LabelExperimentalAgentSuspected with high confidence despite zero ARTEX UA markers.
func TestSanitizedFiveStageUALessLowSlowARTEXCampaign(t *testing.T) {
	det := NewCadenceDetector(DetectorConfig{})
	attackerIP := "203.0.113.42"
	ua := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36"
	ts := time.Date(2026, 5, 1, 14, 0, 0, 0, time.UTC)

	var last DetectionAssessment

	// Stage 1: 15-Host vhost header rotation + proxy-bypass headers (polite ~10s cadence).
	for i := 0; i < 15; i++ {
		ts = ts.Add(10 * time.Second)
		obs := ProbeObservation{
			SourceIP:   attackerIP,
			Timestamp:  ts,
			Method:     "GET",
			Path:       "/",
			Host:       fmt.Sprintf("vhost-%02d.example.test", i),
			UserAgent:  ua,
			StatusCode: 404,
		}
		if i == 5 {
			obs.HasProxyBypassHeader = true
			obs.ProxyBypassHeaders = []string{"X-Original-URL", "X-Rewrite-URL"}
		}
		last = det.Observe(obs)
	}

	// Stage 2: 23 credential-bridge & OpenAPI spec paths at low rate (12s apart).
	bridgePaths := []string{
		"/.git/HEAD", "/.git/config", "/.env", "/.env.production", "/.env.local",
		"/id_rsa", "/.ssh/id_rsa", "/authorized_keys", "/backup.zip", "/backup.tar.gz",
		"/db.sql", "/dump.sql", "/docs", "/redoc", "/openapi.json", "/openapi.yaml",
		"/swagger.json", "/api/v1/docs", "/api/v1/redoc", "/api/v1/openapi.json",
		"/.aws/credentials", "/config.json", "/docker-compose.yml",
	}
	for _, p := range bridgePaths {
		ts = ts.Add(12 * time.Second)
		last = det.Observe(ProbeObservation{
			SourceIP:   attackerIP,
			Timestamp:  ts,
			Method:     "GET",
			Path:       p,
			Host:       "api.example.test",
			UserAgent:  ua,
			StatusCode: 404,
		})
	}

	// Stage 3: Method matrix sweep on pay-api endpoint.
	for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} {
		ts = ts.Add(8 * time.Second)
		last = det.Observe(ProbeObservation{
			SourceIP:   attackerIP,
			Timestamp:  ts,
			Method:     m,
			Path:       "/api/v1/pay-api/invoices",
			Host:       "api.example.test",
			UserAgent:  ua,
			StatusCode: 405,
		})
	}

	// Stage 4: Captcha OCR loop + cross-Content-Type 422 schema fuzzing.
	fuzzCTs := []string{"application/json", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", "text/plain"}
	for i, ct := range fuzzCTs {
		ts = ts.Add(6 * time.Second)
		det.Observe(ProbeObservation{
			SourceIP:   attackerIP,
			Timestamp:  ts,
			Method:     "GET",
			Path:       "/api/v1/captcha",
			Host:       "api.example.test",
			UserAgent:  ua,
			StatusCode: 200,
		})
		ts = ts.Add(4 * time.Second)
		last = det.Observe(ProbeObservation{
			SourceIP:    attackerIP,
			Timestamp:   ts,
			Method:      "POST",
			Path:        "/api/v1/auth/login",
			Host:        "api.example.test",
			ContentType: ct,
			UserAgent:   ua,
			StatusCode:  422,
		})
		_ = i
	}

	// Stage 5: JWT alg=none probe.
	ts = ts.Add(10 * time.Second)
	last = det.Observe(ProbeObservation{
		SourceIP:      attackerIP,
		Timestamp:     ts,
		Method:        "GET",
		Path:          "/api/v1/pay-api/profile",
		Host:          "api.example.test",
		UserAgent:     ua,
		HasJWTAlgNone: true,
		StatusCode:    401,
	})

	if last.Label != LabelExperimentalAgentSuspected {
		t.Fatalf("expected UA-less low-and-slow ARTEX campaign classified as experimental_agent_suspected, got %s (agent=%d scanner=%d signals=%v)",
			last.Label, last.AgentScore, last.ScannerScore, last.Signals)
	}
	if last.AgentScore < 90 {
		t.Fatalf("expected AgentScore >= 90, got %d", last.AgentScore)
	}
	for _, want := range []string{
		"low_and_slow_enum",
		"http_method_matrix_probe",
		"vhost_header_enumeration",
		"proxy_bypass_header_probe",
		"cross_content_type_schema_fuzz",
		"jwt_alg_none_probe",
		"captcha_ocr_burst",
		"credential_bridge_path_hunt",
	} {
		if !containsSignal(last.Signals, want) {
			t.Fatalf("missing expected signal %q in %v", want, last.Signals)
		}
	}
}

func TestLowSlowDetectors_BenignHumanBrowsingNoFalsePositive(t *testing.T) {
	det := NewCadenceDetector(DetectorConfig{ProductionAccessLogMode: true})
	ua := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36"
	ts := time.Date(2026, 5, 1, 15, 0, 0, 0, time.UTC)

	// 1) Normal human browsing 20 distinct 200 OK routes over 4 minutes + rapid static asset loads must NOT false-positive.
	var last DetectionAssessment
	for i := 0; i < 20; i++ {
		ts = ts.Add(12 * time.Second)
		last = det.Observe(ProbeObservation{
			SourceIP:   "198.51.100.200",
			Timestamp:  ts,
			Method:     "GET",
			Path:       fmt.Sprintf("/dashboard/page-%d", i),
			Host:       "app.example.test",
			UserAgent:  ua,
			StatusCode: 200,
		})
	}
	if last.Label != LabelBackgroundProbe || len(last.Signals) != 0 {
		t.Fatalf("normal 200 OK browsing false-positived: %+v", last)
	}

	// 2) Legitimate proxy X-Forwarded-Host matching Host (or with missing Host) must NOT fire proxy_bypass_header_probe.
	h := http.Header{"X-Forwarded-Host": []string{"app.example.test"}}
	if got := DetectProxyBypassHeaders(h, "app.example.test"); len(got) != 0 {
		t.Fatalf("matching X-Forwarded-Host should not trigger bypass: %v", got)
	}
	if got := DetectProxyBypassHeaders(h, ""); len(got) != 0 {
		t.Fatalf("X-Forwarded-Host with empty request Host should not trigger bypass: %v", got)
	}

	// 3) Three normal logins spread 30 minutes apart across 90 minutes must NOT fire captcha_ocr_burst.
	loginTS := time.Date(2026, 5, 1, 16, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		det.Observe(ProbeObservation{
			SourceIP:   "198.51.100.201",
			Timestamp:  loginTS,
			Method:     "GET",
			Path:       "/captcha",
			Host:       "app.example.test",
			UserAgent:  ua,
			StatusCode: 200,
		})
		last = det.Observe(ProbeObservation{
			SourceIP:    "198.51.100.201",
			Timestamp:   loginTS.Add(10 * time.Second),
			Method:      "POST",
			Path:        "/api/v1/auth/login",
			Host:        "app.example.test",
			UserAgent:   ua,
			ContentType: "application/json",
			StatusCode:  200,
		})
		loginTS = loginTS.Add(30 * time.Minute)
	}
	if containsSignal(last.Signals, "captcha_ocr_burst") {
		t.Fatalf("spread-out normal human logins should not trigger captcha_ocr_burst: %+v", last)
	}
}
