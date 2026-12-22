package target

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// exposureLab serves several host names from httptest servers through one dialer. A request for a host that has
// no server is recorded and refused, so a test can assert that a host was never contacted.
type exposureLab struct {
	t        *testing.T
	client   *http.Client
	mu       sync.Mutex
	requests []string
}

func newExposureLab(t *testing.T, hosts map[string]http.Handler) *exposureLab {
	t.Helper()
	lab := &exposureLab{t: t}
	addrs := make(map[string]string)
	for host, h := range hosts {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			lab.mu.Lock()
			lab.requests = append(lab.requests, r.Method+" "+r.Host+r.URL.RequestURI())
			lab.mu.Unlock()
			h.ServeHTTP(w, r)
		}))
		t.Cleanup(srv.Close)
		addrs[host+":80"] = srv.Listener.Addr().String()
	}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			real, ok := addrs[addr]
			if !ok {
				lab.mu.Lock()
				lab.requests = append(lab.requests, "DIAL "+addr)
				lab.mu.Unlock()
				return nil, fmt.Errorf("lab: no server for %s", addr)
			}
			return (&net.Dialer{}).DialContext(ctx, network, real)
		},
	}
	t.Cleanup(transport.CloseIdleConnections)
	// Redirects are followed by this client on purpose: the check has to turn that off itself.
	lab.client = &http.Client{Transport: transport}
	return lab
}

func (l *exposureLab) hits(substr string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, r := range l.requests {
		if strings.Contains(r, substr) {
			n++
		}
	}
	return n
}

type labDNS struct{}

func (labDNS) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("203.0.113.10")}}, nil
}
func (labDNS) LookupCNAME(context.Context, string) (string, error) { return "", nil }
func (labDNS) LookupNS(context.Context, string) ([]*net.NS, error) { return nil, nil }
func (labDNS) LookupMX(context.Context, string) ([]*net.MX, error) { return nil, nil }
func (labDNS) LookupTXT(context.Context, string) ([]string, error) { return nil, nil }

func (l *exposureLab) collector() *L0Collector {
	c := NewL0Collector()
	c.DNS = labDNS{}
	c.HTTP = l.client
	c.Ports = []int{80}
	c.TCP = TCPProberFunc(func(_ context.Context, _ string, port int) (TCPProbeResult, error) {
		return TCPProbeResult{Open: port == 80}, nil
	})
	return c
}

func (l *exposureLab) collect(c *L0Collector, rawTarget string) core.EvalContext {
	l.t.Helper()
	spec, err := Resolve(rawTarget)
	if err != nil {
		l.t.Fatal(err)
	}
	facts, err := c.CollectSpec(context.Background(), spec)
	if err != nil {
		l.t.Fatal(err)
	}
	for _, f := range facts {
		if err := core.ValidateEvidence(f.Data); err != nil {
			l.t.Fatalf("%s: %v", f.Kind, err)
		}
	}
	return core.NewEvalContext(facts, nil, time.Now())
}

func bundlesFact(t *testing.T, eval core.EvalContext) map[string]any {
	t.Helper()
	facts := eval.FactsOfKind(FactL0WebBundles)
	if len(facts) != 1 {
		t.Fatalf("l0.web_bundles facts = %d, want 1", len(facts))
	}
	return facts[0].Data
}

func records(t *testing.T, data map[string]any, key string) []map[string]any {
	t.Helper()
	raw, err := json.Marshal(data[key])
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func page(scripts ...string) string {
	var b strings.Builder
	b.WriteString("<!doctype html><html><head>")
	for _, s := range scripts {
		b.WriteString(s)
	}
	b.WriteString(`</head><body><div id="root"></div></body></html>`)
	return b.String()
}

// site serves fixed files and a plain 404 for everything else.
func site(files map[string]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, ".js"):
			w.Header().Set("Content-Type", "text/javascript")
		case strings.HasSuffix(r.URL.Path, ".map"), strings.HasSuffix(r.URL.Path, ".json"):
			w.Header().Set("Content-Type", "application/json")
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
		}
		_, _ = io.WriteString(w, body)
	}
}

func sourceMapJSON(t *testing.T, sources, contents []string) string {
	t.Helper()
	m := map[string]any{"version": 3, "file": "index.js", "names": []string{}, "mappings": "AAAA", "sources": sources}
	if contents != nil {
		m["sourcesContent"] = contents
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestWebExposureViteSiteWithSourceMaps(t *testing.T) {
	const marker = "SOURCE_BODY_MARKER"
	lab := newExposureLab(t, map[string]http.Handler{"shop.example.test": site(map[string]string{
		"/": page(
			`<script type="module" crossorigin src="/assets/index-BxYz12.js"></script>`,
			`<link rel="modulepreload" href="/assets/vendor-Q1w2.js">`,
			`<!-- <script src="/assets/old.js"></script> -->`,
		),
		"/assets/index-BxYz12.js": `const d=["assets/AdminUsers-9f8e.js","assets/Home-1a2b.js"];import("./AdminUsers-9f8e.js");fetch("/api/v1/users");` +
			"\n//# sourceMappingURL=index-BxYz12.js.map",
		"/assets/index-BxYz12.js.map": sourceMapJSON(t,
			[]string{"../../node_modules/react/index.js", "../../src/main.tsx", "/Users/jdoe/work/shop/src/admin/Impersonate.tsx"},
			[]string{"react", marker, marker}),
		"/assets/vendor-Q1w2.js":         `export const v=1;`,
		"/assets/AdminUsers-9f8e.js":     `fetch("/api/admin/users/42")`,
		"/assets/Home-1a2b.js":           `export default 1`,
		"/assets/AdminUsers-9f8e.js.map": sourceMapJSON(t, []string{"../../src/admin/Users.tsx"}, nil),
	})})
	eval := lab.collect(lab.collector(), "http://shop.example.test")
	data := bundlesFact(t, eval)
	if data["status"] != exposureAssessed || data["bundler"] != "vite" {
		t.Fatalf("status=%v bundler=%v limits=%v", data["status"], data["bundler"], data["limits_reached"])
	}
	if n := data["bundles_scanned"]; n != 4 {
		t.Fatalf("bundles_scanned = %v, want 4", n)
	}
	maps := records(t, data, "source_maps")
	if len(maps) != 2 {
		t.Fatalf("source maps = %+v, want 2", maps)
	}
	first := maps[0]
	if first["map_path"] != "/assets/index-BxYz12.js.map" || first["discovery"] != "comment" ||
		first["sources_content"] != true || first["source_count"] != float64(3) ||
		first["first_party_source_count"] != float64(2) || first["private_module_count"] != float64(1) ||
		first["absolute_build_paths"] != true {
		t.Fatalf("first map = %+v", first)
	}
	if maps[1]["discovery"] != "bundle_suffix" || maps[1]["sources_content"] != false {
		t.Fatalf("second map = %+v", maps[1])
	}
	all := fmt.Sprintf("%+v", eval.FactsOfKind(FactL0WebBundles))
	if strings.Contains(all, marker) || strings.Contains(all, "jdoe") {
		t.Fatalf("fact holds source code or a user name: %s", all)
	}
	if lab.hits("old.js") != 0 {
		t.Fatal("a commented-out script was requested")
	}
	if got := data["admin_path_examples"]; !reflect.DeepEqual(got, []string{"/api/admin/users/{}"}) {
		t.Fatalf("admin_path_examples = %v", got)
	}
}

func TestWebExposureWebpackSiteWithoutSourceMaps(t *testing.T) {
	files := map[string]string{}
	var tags []string
	for i := 0; i < 6; i++ {
		p := fmt.Sprintf("/static/js/%d.chunk.js", i)
		tags = append(tags, `<script defer src="`+p+`"></script>`)
		files[p] = `(self.webpackChunk=self.webpackChunk||[]).push([[1],{}]);`
	}
	files["/"] = page(tags...)
	lab := newExposureLab(t, map[string]http.Handler{"shop.example.test": site(files)})
	data := bundlesFact(t, lab.collect(lab.collector(), "http://shop.example.test"))
	if maps := records(t, data, "source_maps"); len(maps) != 0 {
		t.Fatalf("source maps = %+v, want none", maps)
	}
	if data["bundles_scanned"] != 6 || data["status"] != exposureAssessed {
		t.Fatalf("fact = %+v", data)
	}
	if n := lab.hits(".js.map"); n != maxGuessedMapMisses {
		t.Fatalf("guessed map requests = %d, want %d", n, maxGuessedMapMisses)
	}
}

func TestWebExposureSourceMapHeaderAndInline(t *testing.T) {
	inline := "data:application/json;charset=utf-8;base64," +
		base64.StdEncoding.EncodeToString([]byte(sourceMapJSON(t, []string{"src/app.ts"}, []string{"let a=1"})))
	lab := newExposureLab(t, map[string]http.Handler{"shop.example.test": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/a.js" {
			w.Header().Set("SourceMap", "/maps/a.json")
		}
		site(map[string]string{
			"/":            page(`<script src=/a.js></script>`, `<script src='b.js?v=3'></script>`),
			"/a.js":        `var a=1`,
			"/maps/a.json": sourceMapJSON(t, []string{"src/a.ts"}, nil),
			"/b.js":        "var b=1\n//# sourceMappingURL=" + inline,
		})(w, r)
	})})
	maps := records(t, bundlesFact(t, lab.collect(lab.collector(), "http://shop.example.test")), "source_maps")
	if len(maps) != 2 || maps[0]["discovery"] != "header" || maps[1]["discovery"] != "inline" || maps[1]["sources_content"] != true {
		t.Fatalf("source maps = %+v", maps)
	}
}

func TestWebExposureCatchAllSPAHasNoFalseMapOrConfig(t *testing.T) {
	for name, contentType := range map[string]string{"html": "text/html", "mislabeled": "application/json"} {
		t.Run(name, func(t *testing.T) {
			lab := newExposureLab(t, map[string]http.Handler{"shop.example.test": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/app.js" {
					w.Header().Set("Content-Type", "text/javascript")
					_, _ = io.WriteString(w, "var a=1\n//# sourceMappingURL=app.js.map")
					return
				}
				w.Header().Set("Content-Type", contentType)
				if r.URL.Path == "/" {
					w.Header().Set("Content-Type", "text/html")
				}
				_, _ = io.WriteString(w, page(`<script src="/app.js"></script>`))
			})})
			eval := lab.collect(lab.collector(), "http://shop.example.test")
			data := bundlesFact(t, eval)
			if maps := records(t, data, "source_maps"); len(maps) != 0 {
				t.Fatalf("catch-all HTML recorded as a source map: %+v", maps)
			}
			if data["bundles_scanned"] != 1 {
				t.Fatalf("bundles_scanned = %v, want 1", data["bundles_scanned"])
			}
			for _, kind := range []string{FactL0ConfigEndpoint, FactL0ErrorPage, FactL0BundleKey} {
				if got := eval.FactsOfKind(kind); len(got) != 0 {
					t.Fatalf("%s = %+v, want none", kind, got)
				}
			}
		})
	}
}

func TestWebExposureCDNBundleIsRecordedNotFetched(t *testing.T) {
	cdn := site(map[string]string{"/app.js": `var a=1`, "/app.js.map": sourceMapJSON(t, []string{"src/a.ts"}, nil)})
	hosts := map[string]http.Handler{
		"shop.example.test": site(map[string]string{
			"/": page(`<script src="//cdn.example.invalid/lib.js"></script>`, `<script src="http://static.example.test/app.js"></script>`,
				`<script src="/own.js"></script>`, `<script src="http://shop.example.test:8080/other-port.js"></script>`,
				`<script src="http://user:x@shop.example.test/cred.js"></script>`),
			"/own.js": "var a\n//# sourceMappingURL=http://maps.example.invalid/own.js.map",
		}),
		"static.example.test": cdn,
	}
	lab := newExposureLab(t, hosts)
	data := bundlesFact(t, lab.collect(lab.collector(), "http://shop.example.test"))
	if n := lab.hits("cdn.example.invalid") + lab.hits("static.example.test") + lab.hits("maps.example.invalid") + lab.hits(":8080") + lab.hits("cred.js"); n != 0 {
		t.Fatalf("%d requests left the target: %v", n, lab.requests)
	}
	want := []string{"cdn.example.invalid", "shop.example.test", "static.example.test"}
	if got := data["unfetched_script_hosts"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("unfetched_script_hosts = %v, want %v", got, want)
	}
	if got := data["unfetched_map_hosts"]; !reflect.DeepEqual(got, []string{"maps.example.invalid"}) {
		t.Fatalf("unfetched_map_hosts = %v", got)
	}

	// The same bundle is fetched once its host is one of the user's targets.
	lab = newExposureLab(t, hosts)
	c := lab.collector()
	c.ConfiguredTargets = []core.TargetConfig{{ID: "static", Type: core.TargetTypeSSH, Host: "static.example.test"}}
	data = bundlesFact(t, lab.collect(c, "http://shop.example.test"))
	if lab.hits("GET static.example.test/app.js") == 0 || lab.hits("cdn.example.invalid") != 0 {
		t.Fatalf("requests = %v", lab.requests)
	}
	if maps := records(t, data, "source_maps"); len(maps) != 1 {
		t.Fatalf("source maps = %+v, want 1", maps)
	}
}

func TestWebExposureRedirects(t *testing.T) {
	redirect := func(to string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, to, http.StatusFound) }
	}
	t.Run("landing page to another host", func(t *testing.T) {
		lab := newExposureLab(t, map[string]http.Handler{
			"shop.example.test":  redirect("http://other.example.invalid/"),
			"other.example.test": site(map[string]string{"/": page()}),
		})
		data := bundlesFact(t, lab.collect(lab.collector(), "http://shop.example.test"))
		if data["status"] != exposureNotAssessed || data["reason"] != "redirects_to_unconfigured_host" || data["redirect_host"] != "other.example.invalid" {
			t.Fatalf("fact = %+v", data)
		}
		// The existing recon in this collector uses the caller's client; only this check's requests count here.
		scan := (&L0Collector{}).newWebExposureScan(Spec{})
		lab.requests = nil
		scan.collectWebExposure(context.Background(), lab.client, "t", "http://shop.example.test", "shop.example.test", 80, false, false, errorProbes{}, time.Second, time.Now())
		if n := lab.hits("other.example"); n != 0 {
			t.Fatalf("redirect to another host was followed: %v", lab.requests)
		}
	})
	t.Run("bundle to another host", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.Handle("/app.js", redirect("http://other.example.invalid/app.js"))
		mux.Handle("/", site(map[string]string{"/": page(`<script src="/app.js"></script>`)}))
		lab := newExposureLab(t, map[string]http.Handler{"shop.example.test": mux})
		data := bundlesFact(t, lab.collect(lab.collector(), "http://shop.example.test"))
		if data["bundles_missing"] != 1 || lab.hits("other.example.invalid") != 0 {
			t.Fatalf("fact = %+v requests = %v", data, lab.requests)
		}
	})
	t.Run("same host", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" {
				http.Redirect(w, r, "/en/", http.StatusFound)
				return
			}
			site(map[string]string{"/en/": page(`<script src="app.js"></script>`), "/en/app.js": "var a"})(w, r)
		})
		lab := newExposureLab(t, map[string]http.Handler{"shop.example.test": mux})
		if data := bundlesFact(t, lab.collect(lab.collector(), "http://shop.example.test")); data["bundles_scanned"] != 1 {
			t.Fatalf("fact = %+v", data)
		}
	})
	t.Run("loop", func(t *testing.T) {
		scan := (&L0Collector{}).newWebExposureScan(Spec{})
		lab := newExposureLab(t, map[string]http.Handler{"shop.example.test": redirect("/")})
		facts := scan.collectWebExposure(context.Background(), lab.client, "t", "http://shop.example.test", "shop.example.test", 80, false, false, errorProbes{}, time.Second, time.Now())
		if len(facts) != 1 || facts[0].Data["reason"] != "too_many_redirects" || scan.requests != 1+maxLandingRedirects {
			t.Fatalf("requests = %d facts = %+v", scan.requests, facts)
		}
	})
}

func TestWebExposureHugeBundleIsCut(t *testing.T) {
	const size = 200 << 20
	written := make(chan int64, 1)
	key := "AKIA" + "Q7RSTUVW2XYZ3456"
	lab := newExposureLab(t, map[string]http.Handler{"shop.example.test": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/big.js" {
			site(map[string]string{"/": page(`<script src="/big.js"></script>`)})(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/javascript")
		w.Header().Set("Content-Length", fmt.Sprint(size))
		total, _ := io.WriteString(w, `var k="`+key+`";`)
		block := []byte(strings.Repeat("var a=1;", 8192))
		sum := int64(total)
		for sum < size {
			n, err := w.Write(block)
			sum += int64(n)
			if err != nil {
				break
			}
		}
		written <- sum
	})})
	eval := lab.collect(lab.collector(), "http://shop.example.test")
	data := bundlesFact(t, eval)
	if data["bundles_truncated"] != 1 || data["status"] != exposurePartial {
		t.Fatalf("fact = %+v", data)
	}
	if keys := eval.FactsOfKind(FactL0BundleKey); len(keys) != 1 {
		t.Fatalf("keys = %+v, want the one before the cut", keys)
	}
	select {
	case n := <-written:
		// Socket buffers hold some data beyond what was read.
		if n > 4*maxBundleBytes {
			t.Fatalf("server sent %d bytes, limit is %d", n, maxBundleBytes)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the connection was not closed at the read limit")
	}
}

func TestWebExposureSlowServerIsBounded(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	lab := newExposureLab(t, map[string]http.Handler{"shop.example.test": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" && r.URL.RawQuery == "" {
			site(map[string]string{"/": page(
				`<script src="/a.js"></script>`, `<script src="/b.js"></script>`, `<script src="/c.js"></script>`,
				`<script src="/d.js"></script>`, `<script src="/e.js"></script>`)})(w, r)
			return
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})})
	scan := (&L0Collector{}).newWebExposureScan(Spec{})
	started := time.Now()
	facts := scan.collectWebExposure(context.Background(), lab.client, "t", "http://shop.example.test", "shop.example.test", 80, false, false, errorProbes{}, 100*time.Millisecond, time.Now())
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("took %s", elapsed)
	}
	if scan.requests != 1+maxExposureFailures {
		t.Fatalf("requests = %d, want %d", scan.requests, 1+maxExposureFailures)
	}
	if facts[0].Data["status"] != exposurePartial || !reflect.DeepEqual(facts[0].Data["limits_reached"], []string{"unavailable"}) {
		t.Fatalf("fact = %+v", facts[0].Data)
	}
}

// Every bundle has its own map, chunks are plentiful, and every config path answers: the plan's worst case.
func TestWebExposureRequestCap(t *testing.T) {
	var tags []string
	for i := 0; i < 40; i++ {
		tags = append(tags, fmt.Sprintf(`<script src="/js/m%d.js"></script>`, i))
	}
	lab := newExposureLab(t, map[string]http.Handler{"shop.example.test": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case p == "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, page(tags...))
		case strings.HasSuffix(p, ".map"):
			_, _ = io.WriteString(w, sourceMapJSON(t, []string{"src" + p}, nil))
		case strings.HasSuffix(p, ".js"):
			w.Header().Set("Content-Type", "text/javascript")
			var b strings.Builder
			for i := 0; i < 50; i++ {
				fmt.Fprintf(&b, "import('./chunk%d.js');", i)
			}
			_, _ = io.WriteString(w, b.String())
		default:
			http.NotFound(w, r)
		}
	})})
	scan := (&L0Collector{}).newWebExposureScan(Spec{})
	collect := func(origin string) []core.Fact {
		return scan.collectWebExposure(context.Background(), lab.client, "t", origin, "shop.example.test", 80, false, false, errorProbes{}, time.Second, time.Now())
	}
	collect("http://shop.example.test")
	if scan.requests > maxExposureRequests || scan.requests != len(lab.requests) {
		t.Fatalf("requests = %d (server saw %d), cap %d", scan.requests, len(lab.requests), maxExposureRequests)
	}
	first := scan.requests
	if first != 1+2*(maxEntryBundles+maxChunkBundles)+len(runtimeConfigPaths)+1 {
		t.Fatalf("requests = %d, plan differs from the documented one", first)
	}
	collect("http://shop.example.test")
	if scan.requests > maxExposureRequests {
		t.Fatalf("a second origin raised the count to %d, cap %d", scan.requests, maxExposureRequests)
	}
	for _, r := range lab.requests {
		if !strings.HasPrefix(r, "GET ") {
			t.Fatalf("unexpected request %q", r)
		}
	}
}

func TestWebExposureConfigEndpoints(t *testing.T) {
	secret := "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
	lab := newExposureLab(t, map[string]http.Handler{"shop.example.test": site(map[string]string{
		"/":                   page(`<script src="/env.js"></script>`),
		"/env.js":             `window.ENV={"API_URL":"https://shop.example.test/api","STRIPE":"` + secret + `"}`,
		"/config.js":          `window.config={apiUrl:"https://shop.example.test/api",theme:"dark"}`,
		"/assets/config.json": `{"apiUrl":"http://10.20.30.40:8080/api","auth":"http://auth.svc.cluster.local"}`,
	})})
	eval := lab.collect(lab.collector(), "http://shop.example.test")
	got := map[string]map[string]any{}
	for _, f := range eval.FactsOfKind(FactL0ConfigEndpoint) {
		got[fmt.Sprint(f.Data["config_path"])] = f.Data
	}
	if len(got) != 2 {
		t.Fatalf("config facts = %+v, want /env.js and /assets/config.json", got)
	}
	keys := records(t, got["/env.js"], "keys_found")
	if len(keys) != 1 || keys[0]["severity"] != string(core.RiskCritical) || keys[0]["key_name"] != "STRIPE" {
		t.Fatalf("keys_found = %+v", keys)
	}
	if a := got["/assets/config.json"]["internal_addresses"]; !reflect.DeepEqual(a, []string{"10.20.30.40", "auth.svc.cluster.local"}) {
		t.Fatalf("internal_addresses = %v", a)
	}
	if lab.hits("GET shop.example.test/env.js") != 1 {
		t.Fatalf("env.js requested more than once: %v", lab.requests)
	}
	if strings.Contains(fmt.Sprintf("%+v", eval), secret) {
		t.Fatal("a fact holds the secret value")
	}
}

func TestWebExposureReusesErrorProbeResponses(t *testing.T) {
	debug := `<html><head><title>Page not found at /x</title></head><body>` + strings.Repeat("<p>pad</p>", 1200) +
		`<p>Using the URLconf defined in <code>shop.urls</code></p><div id="explanation"><p>You’re seeing this error because you have <code>DEBUG = True</code> in your Django settings file.</p></div></body></html>`
	lab := newExposureLab(t, map[string]http.Handler{"shop.example.test": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			_, _ = io.WriteString(w, page())
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, debug)
	})})
	eval := lab.collect(lab.collector(), "http://shop.example.test")
	facts := eval.FactsOfKind(FactL0ErrorPage)
	if len(facts) != 1 || facts[0].Data["framework"] != "django" || facts[0].Data["disclosure"] != errorDebugPage {
		t.Fatalf("error page facts = %+v", facts)
	}
	if n := lab.hits("shop.example.test" + errorDiffRootProbePath); n != 1 {
		t.Fatalf("nonexistent path requested %d times, want 1", n)
	}
	if lab.hits("?"+malformedQuery) != 0 {
		t.Fatal("a second error request was sent after a debug page was already seen")
	}
}

func TestWebExposureMalformedQuery(t *testing.T) {
	lab := newExposureLab(t, map[string]http.Handler{"shop.example.test": http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery == malformedQuery {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "URIError: URI malformed\n    at decodeURIComponent (<anonymous>)\n    at parse (/srv/shop/node_modules/express/lib/a.js:12:3)\n    at next (/srv/shop/server.js:40:7)\n")
			return
		}
		site(map[string]string{"/": page()})(w, r)
	})})
	facts := lab.collect(lab.collector(), "http://shop.example.test").FactsOfKind(FactL0ErrorPage)
	if len(facts) != 1 || facts[0].Data["disclosure"] != errorStackTrace || facts[0].Data["framework"] != "express" {
		t.Fatalf("error page facts = %+v", facts)
	}
	if lab.hits("?"+malformedQuery) != 1 {
		t.Fatalf("malformed query sent %d times", lab.hits("?"+malformedQuery))
	}
}

func TestWebExposureDisabledAndCIDR(t *testing.T) {
	lab := newExposureLab(t, map[string]http.Handler{"shop.example.test": site(map[string]string{"/": page(`<script src="/a.js"></script>`)})})
	c := lab.collector()
	c.DisableWebExposure = true
	if got := lab.collect(c, "http://shop.example.test").FactsOfKind(FactL0WebBundles); len(got) != 0 || lab.hits("/a.js") != 0 {
		t.Fatalf("facts = %+v requests = %v", got, lab.requests)
	}
	lab = newExposureLab(t, map[string]http.Handler{"203.0.113.1": site(map[string]string{"/": page(`<script src="/a.js"></script>`)})})
	if got := lab.collect(lab.collector(), "203.0.113.0/30").FactsOfKind(FactL0WebBundles); len(got) != 0 || lab.hits("/a.js") != 0 {
		t.Fatalf("CIDR sweep ran the web exposure check: %v", lab.requests)
	}
}

func TestExposureOriginAllows(t *testing.T) {
	origin, _ := url.Parse("https://shop.example.test:8443")
	o := &exposureOrigin{origin: origin, scan: &webExposureScan{hosts: webHostsFromTargets([]core.TargetConfig{
		{ID: "a", Type: core.TargetTypeSSH, Host: "static.example.test"},
		{ID: "b", Type: core.TargetTypeSSH, Host: "https://assets.example.test:9443/x"},
		{ID: "c", Type: core.TargetTypeSSH, Host: "198.51.100.0/24"},
	})}}
	for raw, want := range map[string]bool{
		"https://shop.example.test:8443/a.js":    true,
		"https://SHOP.example.test./a.js":        true,
		"http://shop.example.test/a.js":          true,
		"https://shop.example.test:9200/a.js":    false,
		"http://shop.example.test:8443/a.js":     false,
		"https://static.example.test/a.js":       true,
		"https://static.example.test:8443/a.js":  false,
		"https://assets.example.test:9443/a.js":  true,
		"https://evil-shop.example.test/a.js":    false,
		"https://shop.example.test.invalid/a.js": false,
		"https://198.51.100.7/a.js":              false,
		"http://127.0.0.1/a.js":                  false,
		"http://[::1]/a.js":                      false,
		"ftp://shop.example.test/a.js":           false,
		"file:///etc/passwd":                     false,
		"https://u:p@shop.example.test:8443/a":   false,
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := o.allows(u); got != want {
			t.Errorf("allows(%s) = %v, want %v", raw, got, want)
		}
	}
}
