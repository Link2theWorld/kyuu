package target

import (
	"encoding/base64"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets"
)

// Fixture keys are assembled at run time so the repository holds no string in a provider's key format.
const (
	alnum24 = "4eC39HqLyjWDarjtT1zdp7dc"
	alnum36 = "a8Kd72hQpZ91mVx04LtRwYb63NcSfJ5eGu7T"
	hex32   = "3f9a1c0b7d2e4f6a8b5c9d0e1f2a3b4c"
)

func jwtFixture(claims string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc([]byte(claims)) + "." + strings.Repeat("s1G", 14)
}

func pemFixture(newline string) string {
	return "-----BEGIN " + "PRIVATE KEY-----" + newline + strings.Repeat("MIIEvQIBADANBgkqhkiG9w0BAQEFAASC", 4) + newline + "-----END " + "PRIVATE KEY-----"
}

func TestScanBundleKeysKinds(t *testing.T) {
	google := "AIza" + "SyD4kQ7wXz9vB2nM5cR8tL1pF6hJ3gS0aEu"
	aws40 := "wJalrXUtnFEMI/K7MDENG+bPxRfiCY" + "q9ZkT4sVu2"
	clerk := "pk_live_" + base64.RawStdEncoding.EncodeToString([]byte("clerk.shop.example.test$"))
	tests := []struct {
		name, text, rule, keyName string
		public                    bool
		severity                  core.RiskLevel
	}{
		{"supabase service role", `createClient(u,"` + jwtFixture(`{"iss":"supabase","role":"service_role"}`) + `")`, "supabase_service_role_key", "", false, core.RiskCritical},
		{"supabase anon", `{supabaseKey:"` + jwtFixture(`{"iss":"supabase","role":"anon"}`) + `"}`, keySupabaseAnon, "supabaseKey", true, ""},
		{"supabase secret", `const k="sb_secret_` + alnum24 + `"`, "supabase_secret_key", "k", false, core.RiskCritical},
		{"supabase publishable", `const k="sb_publishable_` + alnum24 + `"`, keySupabasePublishable, "k", true, ""},
		{"other jwt", `t="` + jwtFixture(`{"sub":"u-7731"}`) + `"`, keyJWT, "t", true, ""},
		{"stripe live", `stripe:"sk_live_` + alnum24 + `"`, secrets.KindStripeAPIKey, "stripe", false, core.RiskCritical},
		{"stripe restricted", `stripe:"rk_live_` + alnum24 + `"`, secrets.KindStripeAPIKey, "stripe", false, core.RiskHigh},
		{"stripe test", `stripe:"sk_test_` + alnum24 + `"`, secrets.KindStripeAPIKey, "stripe", false, core.RiskMedium},
		{"stripe publishable", `loadStripe("pk_live_` + alnum24 + `")`, keyStripePublishable, "", true, ""},
		{"clerk publishable", `publishableKey:"` + clerk + `"`, keyClerkPublishable, "publishableKey", true, ""},
		{"openai project", `apiKey:"sk-proj-` + alnum36 + `"`, secrets.KindAIAPIKey, "apiKey", false, core.RiskHigh},
		{"openai legacy", `apiKey:"sk-` + alnum36 + `"`, "ai_api_key", "apiKey", false, core.RiskHigh},
		{"anthropic", `x("sk-ant-api03-` + alnum36 + `")`, secrets.KindAIAPIKey, "", false, core.RiskHigh},
		{"aws id", `accessKeyId:"AKIA` + `Q7RSTUVW2XYZ3456"`, secrets.KindAWSAccessKey, "accessKeyId", false, core.RiskHigh},
		{"aws secret", `secretAccessKey:"` + aws40 + `"`, secrets.KindAWSSecretKey, "secretAccessKey", false, core.RiskCritical},
		{"private key escaped", `key:"` + pemFixture(`\n`) + `"`, secrets.KindPEMPrivateKey, "key", false, core.RiskCritical},
		{"private key raw", "const key=`" + pemFixture("\n") + "`", secrets.KindPEMPrivateKey, "key", false, core.RiskCritical},
		{"github", `x="ghp_` + alnum36 + `"`, secrets.KindGitHubToken, "x", false, core.RiskCritical},
		{"slack hook", `fetch("https://hooks.slack.com/services/T0A1B2C3D/B0A1B2C3D/` + alnum24 + `")`, secrets.KindSlackToken, "", false, core.RiskHigh},
		{"database uri", `url="postgres://app:tR7wq9Lm@db.shop.test:5432/shop"`, secrets.KindDatabaseConnectionURI, "url", false, core.RiskCritical},
		{"firebase", `{apiKey:"` + google + `",authDomain:"shop.firebaseapp.com"}`, keyFirebaseWeb, "apiKey", true, ""},
		{"google maps", "s.src=`https://maps.googleapis.com/maps/api/js?key=" + google + "`", keyGoogleMaps, "key", true, ""},
		{"google plain", `{key:"` + google + `"}`, keyGoogleAPI, "key", true, ""},
		{"gemini by name", `VITE_GEMINI_API_KEY:"` + google + `"`, "gemini_api_key", "VITE_GEMINI_API_KEY", false, core.RiskHigh},
		{"gemini by host", `fetch("https://generativelanguage.googleapis.com/v1beta/models?key=` + google + `")`, "gemini_api_key", "key", false, core.RiskHigh},
		{"sentry", `dsn:"https://` + hex32 + `@o4501.ingest.shop.test/4502"`, keySentryDSN, "dsn", true, ""},
		{"recaptcha site", `sitekey:"6L` + "eIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI" + `"`, keyReCAPTCHASite, "sitekey", true, ""},
		{"recaptcha secret", `RECAPTCHA_SECRET:"6L` + "eIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI" + `"`, "recaptcha_secret_key", "RECAPTCHA_SECRET", false, core.RiskHigh},
		{"posthog", `posthog.init("phc_` + alnum36 + `")`, keyPostHogProject, "", true, ""},
		{"posthog personal", `h("phx_` + alnum36 + `")`, "posthog_personal_api_key", "", false, core.RiskHigh},
		{"segment", `{writeKey:"` + alnum24 + `"}`, keySegmentWrite, "writeKey", true, ""},
		{"mapbox public", `accessToken="pk.eyJ` + alnum24 + `.` + alnum24 + `"`, keyMapboxPublic, "accessToken", true, ""},
		{"mapbox secret", `accessToken="sk.eyJ` + alnum24 + `.` + alnum24 + `"`, "mapbox_secret_token", "accessToken", false, core.RiskHigh},
		{"algolia search key", `algoliasearch({apiKey:"` + hex32 + `"})`, keyUnclassifiedClient, "apiKey", true, ""},
		{"client secret", `{clientSecret:"` + alnum36 + `"}`, "", "clientSecret", false, ""},
		{"admin password", `if(p==="x"){} const adminPassword="Winter2026!shop"`, "hardcoded_password", "adminPassword", false, core.RiskHigh},
		{"embedded json", `{\"STRIPE_KEY\":\"sk_live_` + alnum24 + `\"}`, secrets.KindStripeAPIKey, "STRIPE_KEY", false, core.RiskCritical},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := scanBundleKeys("!function(){var a=1;" + tt.text + "}();")
			if len(got) != 1 {
				t.Fatalf("keys = %+v, want 1", got)
			}
			k := got[0]
			if (tt.rule != "" && k.rule != tt.rule) || k.public != tt.public || k.name != tt.keyName || (tt.severity != "" && k.severity != tt.severity) {
				t.Fatalf("key = %+v", k)
			}
			if !k.public && k.severity == "" {
				t.Fatalf("secret %s has no severity", k.rule)
			}
			if len(k.fingerprint) != 64 {
				t.Fatalf("fingerprint = %q", k.fingerprint)
			}
			if k.public {
				return
			}
			if strings.Contains(fmt.Sprintf("%+v", got), alnum24) || strings.Contains(fmt.Sprintf("%+v", got), alnum36) {
				t.Fatal("result holds the value")
			}
		})
	}
}

// Strings taken from ordinary front-end code: labels, SDK constants, styles, and documentation values.
func TestScanBundleKeysIgnoresOrdinaryCode(t *testing.T) {
	for name, text := range map[string]string{
		"validation message": `{password:"Password is required",token:"Token has expired"}`,
		"i18n key":           `{password:"auth.login.password.placeholder2",resetToken:"auth.reset.token.v2"}`,
		"proptypes constant": `var ReactPropTypesSecret="SECRET_DO_NOT_PASS_THIS_OR_YOU_WILL_BE_FIRED";`,
		"field name":         `{password:"newPassword2",secret:"clientSecret"}`,
		"css class":          `className:"sk-cube-grid sk-folding-cube sk-circle-fade-dot"`,
		"css class long":     `className:"sk-loading-placeholder-container-large-12"`,
		"pem header parser":  `if(s.indexOf("-----BEGIN PRIVATE KEY-----")<0)throw 1;return"-----BEGIN PRIVATE KEY-----\n"+b+"\n-----END PRIVATE KEY-----"`,
		"uri docs":           `throw Error("use postgres://user:password@localhost:5432/db")`,
		"uri placeholder":    `h="mongodb://username:password@host:27017/"`,
		"aws docs":           `accessKeyId:"AKIA` + `IOSFODNN7EXAMPLE"`,
		"jwt.io sample":      `t="` + jwtFixture(`{"sub":"1234567890","name":"John Doe"}`) + `"`,
		"csrf token":         `<input name="csrfToken" value="x"><script>var csrfToken="` + alnum36 + `"</script>`,
		"comparison":         `if(e.token==="` + alnum36 + `")`,
		"integrity hash":     `integrity="sha384-` + alnum36 + alnum24 + `"`,
		"chunk hash map":     `{103:"` + hex32 + `",token:"text/html; charset=utf-8"}`,
		"svg path":           `d:"M12.5 3.2c0-1.1.9-2 2-2h3c1.1 0 2 .9 2 2v10.6c0 1.1-.9 2-2 2h-3"`,
		"uuid route":         `path:"/users/3f9a1c0b-7d2e-4f6a-8b5c-9d0e1f2a3b4c"`,
		"endpoint":           `{tokenUrl:"https://auth.example.com/oauth2/v2/token",apiKey:"/api/v1/keys/refresh1"}`,
		"color token":        `{colorToken:"#1a2b3c4d",tokenName:"color-primary-500-hover"}`,
		"base64 font":        `src:url(data:font/woff2;base64,` + strings.Repeat("d09GMgABAAAAAAKIAA0", 500) + `)`,
	} {
		t.Run(name, func(t *testing.T) {
			if got := scanBundleKeys(text); len(got) != 0 {
				t.Fatalf("keys = %+v, want none", got)
			}
		})
	}
}

// scannerMarkers decides which words reach internal/secrets. A sample of every token kind must pass it.
func TestScannerMarkersCoverSecretsDetectors(t *testing.T) {
	samples := map[string]string{
		"aws":         "AKIA" + "Q7RSTUVW2XYZ3456",
		"aws sts":     "ASIA" + "Q7RSTUVW2XYZ3456",
		"github":      "ghp_" + alnum36,
		"github fine": "github_pat_" + "11ABCDEFG0" + alnum24 + "_" + alnum36 + "abcdefghijklmnopqrstuvw",
		"slack":       "xoxb-" + "123456789012-" + alnum24,
		"stripe":      "sk_live_" + alnum24,
		"stripe rk":   "rk_live_" + alnum24,
		"ai":          "sk-ant-" + alnum36,
		"db":          "mysql://app:tR7wq9Lm@db.shop.test/shop",
	}
	for name, v := range samples {
		if len(secrets.ScanContent("x", core.AssetScopeHost, []byte("( "+v), 0)) == 0 {
			t.Errorf("%s: internal/secrets no longer detects the sample; update the test", name)
			continue
		}
		if len(scanBundleKeys(`f("`+v+`")`)) != 1 {
			t.Errorf("%s: detected by internal/secrets but not reached from a bundle", name)
		}
	}
}

func TestScanBundleKeysOffsetAndDedup(t *testing.T) {
	key := "sk_live_" + alnum24
	text := `var a={k:"` + key + `"};var b={z:"` + key + `"}`
	got := scanBundleKeys(text)
	if len(got) != 1 || got[0].offset != strings.Index(text, key) {
		t.Fatalf("keys = %+v", got)
	}
	set := newBundleKeySet()
	for i := 0; i < 8; i++ {
		set.add(fmt.Sprintf("/%d.js", i), "", got)
	}
	list := set.list()
	if len(list) != 1 || list[0].locationCount != 8 || len(list[0].locationData()) != maxKeyLocations {
		t.Fatalf("list = %+v", list)
	}
}

// Content with no key must not cost more than a linear pass: 4 MiB is the largest bundle read.
func TestScanBundleKeysIsLinear(t *testing.T) {
	for name, unit := range map[string]string{
		"minified":  `function a(b,c){return b.token="x",c.apiKey||"/api/v1/items/"+b.id}`,
		"one word":  `AKIAsk-xoxsk_`,
		"quotes":    `="'` + "`",
		"pem heads": "-----BEGIN PRIVATE KEY-----",
		"urls":      `"https://a@b/c"`,
	} {
		t.Run(name, func(t *testing.T) {
			text := strings.Repeat(unit, maxBundleBytes/len(unit))
			started := time.Now()
			scanBundleKeys(text)
			newAPIInventory("shop.example.test").scan(text)
			// Generous for the race detector and shared CI machines.
			if elapsed := time.Since(started); elapsed > 20*time.Second {
				t.Fatalf("took %s", elapsed)
			}
			t.Logf("%s", time.Since(started))
		})
	}
}

func TestAPIInventory(t *testing.T) {
	inv := newAPIInventory("app.example.test")
	inv.scan(`fetch("/api/v1/users/123?x=1");axios.get('/api/v1/users/456');f(` + "`${base}/api/orders/${id}/items`" + `);
		g("https://api.example.test/v2/invoices");g("https://thirdparty.example.com/api/v3/track");
		h("/admin/impersonate");h("http://10.1.2.3:9000/api/health");h("http://billing.svc.cluster.local/rpc/charge");
		i("http://localhost:3000/api/dev");j("https://admin.example.test/api/login");k("https://internal.thirdparty.example.com/x")`)
	if got, want := inv.examples(false), []string{"/api/login", "/api/orders/{}/items", "/api/v1/users/{}", "/v2/invoices"}; !reflect.DeepEqual(got, want) {
		t.Errorf("paths = %v, want %v", got, want)
	}
	if got, want := inv.examples(true), []string{"/admin/impersonate"}; !reflect.DeepEqual(got, want) {
		t.Errorf("admin paths = %v, want %v", got, want)
	}
	if got, want := inv.hostExamples(), []string{"10.1.2.3", "admin.example.test", "billing.svc.cluster.local"}; !reflect.DeepEqual(got, want) {
		t.Errorf("hosts = %v, want %v", got, want)
	}

	clean := newAPIInventory("app.example.test")
	clean.scan(`a("/assets/logo.svg");b("/about");c("//# x");d("/static/api/icon.png");e("M0 0/api");f("/^api$/");g("https://www.w3.org/2000/svg")`)
	if clean.pathCount() != 0 || len(clean.hosts) != 0 {
		t.Errorf("clean bundle: paths=%v hosts=%v", clean.paths, clean.hosts)
	}
}

func TestParseSourceMap(t *testing.T) {
	for name, tt := range map[string]struct {
		data      string
		truncated bool
		ok        bool
		sources   int
	}{
		"plain":              {`{"version":3,"sources":["src/a.ts"],"mappings":"AAAA"}`, false, true, 1},
		"xssi prefix":        {")]}'\n" + `{"version":3,"sources":["src/a.ts"],"mappings":""}`, false, true, 1},
		"index map":          {`{"version":3,"sections":[{"offset":{"line":0,"column":0},"map":{"version":3,"sources":["src/a.ts","src/b.ts"],"mappings":""}}]}`, false, true, 2},
		"null source":        {`{"version":3,"sources":[null],"mappings":""}`, false, true, 1},
		"cut after mappings": {`{"version":3,"mappings":"AAAA","sources":["src/a.ts","sr`, true, true, 1},
		"cut in mappings":    {`{"version":3,"sources":["src/a.ts"],"mappings":"AAAA`, true, true, 1},
		"html":               {`<!doctype html><html></html>`, false, false, 0},
		"other json":         {`{"version":3,"name":"shop"}`, false, false, 0},
		"package json":       {`{"version":"3.0.0","sources":["a"]}`, false, false, 0},
		"wrong version":      {`{"version":1,"sources":["a"],"mappings":""}`, false, false, 0},
		"sources object":     {`{"version":3,"sources":{"a":1},"mappings":""}`, false, false, 0},
		"broken json":        {`{"version":3,"sources":["src/a.ts"],`, false, false, 0},
		"empty":              {``, false, false, 0},
		"array":              {`[3]`, false, false, 0},
	} {
		t.Run(name, func(t *testing.T) {
			rec, ok := parseSourceMap([]byte(tt.data), tt.truncated)
			if ok != tt.ok || (ok && rec.sources != tt.sources) {
				t.Fatalf("ok = %v sources = %d, want %v %d", ok, rec.sources, tt.ok, tt.sources)
			}
		})
	}
	nested := strings.Repeat(`{"version":3,"sections":[{"map":`, 5000)
	if _, ok := parseSourceMap([]byte(nested), true); ok {
		t.Fatal("deeply nested sections accepted")
	}
}

func TestSourceMapKeyKeepsModule(t *testing.T) {
	key := "sk_live_" + alnum24
	rec, ok := parseSourceMap([]byte(sourceMapJSON(t, []string{"src/a.ts", "src/pay.ts"}, []string{"let a", `const k = "` + key + `"`})), false)
	if !ok || len(rec.keys) != 1 || rec.keys[0].source != "src/pay.ts" {
		t.Fatalf("rec = %+v", rec)
	}
	// Sample keys in the comments of a dependency are not the site's secrets.
	rec, ok = parseSourceMap([]byte(sourceMapJSON(t, []string{"../node_modules/sdk/certificates.mjs"},
		[]string{"/** private_key: '" + pemFixture(`\n`) + "' */"})), false)
	if !ok || len(rec.keys) != 0 {
		t.Fatalf("rec = %+v", rec)
	}
}

func TestVendorMapIsNotFirstParty(t *testing.T) {
	if !isVendorBundle("/js/jquery-3.7.1.min.js") || !isVendorBundle("/js/bootstrap.bundle.min.js") {
		t.Fatal("library file not recognized")
	}
	for _, p := range []string{"/js/app.js", "/js/react-admin-panel.js", "/js/vue-store.js", "/js/charts.js"} {
		if isVendorBundle(p) {
			t.Errorf("%s treated as a library", p)
		}
	}
}
