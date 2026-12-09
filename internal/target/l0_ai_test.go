package target_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/target"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
)

// TestL0RecognizesAIServicesWithoutNewRequests checks that L0 names AI services from open ports and the headers
// of its existing HEAD request only, and that ZT-02 treats them as management plane.
func TestL0RecognizesAIServicesWithoutNewRequests(t *testing.T) {
	fixedNow := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	spec, err := target.Resolve("gpu.example.com")
	if err != nil {
		t.Fatal(err)
	}
	col := target.NewL0Collector()
	col.Now = func() time.Time { return fixedNow }
	col.DNS = mockDNSResolver{ips: map[string][]net.IPAddr{"gpu.example.com": {{IP: net.ParseIP("203.0.113.30")}}}}
	open := map[int]bool{11434: true, 4000: true, 3000: true, 6277: true, 8000: true}
	col.TCP = target.TCPProberFunc(func(_ context.Context, _ string, port int) (target.TCPProbeResult, error) {
		return target.TCPProbeResult{Open: open[port]}, nil
	})
	col.HTTP = target.HTTPDoerFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodHead || req.URL.Path != "/" {
			t.Fatalf("L0 sent a new request type: %s %s", req.Method, req.URL.Path)
		}
		hdr := make(http.Header)
		if req.URL.Port() == "4000" {
			hdr.Set("X-Litellm-Version", "1.55.3")
		}
		return &http.Response{StatusCode: http.StatusOK, Header: hdr, Body: io.NopCloser(strings.NewReader(""))}, nil
	})

	facts, err := col.CollectSpec(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	services, versions := socketServices(facts)
	for port, slug := range map[int]string{11434: "ollama", 4000: "litellm", 6277: "mcp-inspector"} {
		if services[port] != slug {
			t.Fatalf("port %d service = %q, want %s (all: %v)", port, services[port], slug, services)
		}
	}
	if versions[4000] != "1.55.3" || versions[11434] != "" {
		t.Fatalf("versions = %v, want only LiteLLM 1.55.3 from its response header", versions)
	}
	for _, port := range []int{3000, 8000} {
		if _, ok := core.AIServiceBySlug(services[port]); ok {
			t.Fatalf("port %d guessed as %s from the port alone", port, services[port])
		}
	}

	cfg, err := spec.BootstrapConfig(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	eval := core.NewEvalContext(facts, cfg, fixedNow)
	reg := core.NewRegistry()
	if err := zerotrust.RegisterAll(reg); err != nil {
		t.Fatal(err)
	}
	got := map[string]core.RiskLevel{}
	for _, r := range reg.Rules() {
		fs, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fs {
			if f.RuleID == zerotrust.RuleZT02PublicManagementPanel {
				got[f.Title] = f.Severity
			}
		}
	}
	for title, sev := range map[string]core.RiskLevel{
		"Ollama 11434 open to the internet":       core.RiskHigh,
		"LiteLLM 4000 open to the internet":       core.RiskCritical,
		"MCP Inspector 6277 open to the internet": core.RiskCritical,
	} {
		if got[title] != sev {
			t.Fatalf("missing %q (%s); got %v", title, sev, got)
		}
	}
}

// TestL0VersionProbeAsksOnlyRecognizedServices checks the opt-in version requests. A service recognized from its
// port is asked its own version endpoint, a default Open WebUI port counts as Open WebUI only when /api/config
// names it, and ports with no version endpoint or a version already in a header get no GET.
func TestL0VersionProbeAsksOnlyRecognizedServices(t *testing.T) {
	spec, err := target.Resolve("gpu.example.com")
	if err != nil {
		t.Fatal(err)
	}
	col := target.NewL0Collector()
	col.VersionProbe = true
	col.Now = func() time.Time { return time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC) }
	col.DNS = mockDNSResolver{ips: map[string][]net.IPAddr{"gpu.example.com": {{IP: net.ParseIP("203.0.113.30")}}}}
	open := map[int]bool{11434: true, 4000: true, 3000: true, 8080: true, 6277: true, 8000: true}
	col.TCP = target.TCPProberFunc(func(_ context.Context, _ string, port int) (target.TCPProbeResult, error) {
		return target.TCPProbeResult{Open: open[port]}, nil
	})
	var mu sync.Mutex
	var gets []string
	col.HTTP = target.HTTPDoerFunc(func(req *http.Request) (*http.Response, error) {
		hdr := make(http.Header)
		body, status := "", http.StatusOK
		switch req.Method {
		case http.MethodHead:
			if req.URL.Path != "/" {
				t.Errorf("HEAD %s", req.URL.Path)
			}
			if req.URL.Port() == "4000" {
				hdr.Set("X-Litellm-Version", "1.55.3")
			}
		case http.MethodGet:
			got := req.URL.Port() + req.URL.Path
			mu.Lock()
			gets = append(gets, got)
			mu.Unlock()
			switch got {
			case "11434/api/version":
				body = `{"version":"0.5.7"}`
			case "3000/api/config":
				body = `{"status":true,"name":"Team Chat (Open WebUI)","version":"v0.5.20","features":{"enable_signup":true}}`
			case "8080/api/config":
				body = `{"name":"Dashboards","version":"11.0.0"}`
			default:
				status = http.StatusNotFound
			}
		default:
			t.Errorf("unexpected %s %s", req.Method, req.URL)
		}
		return &http.Response{StatusCode: status, Header: hdr, Body: io.NopCloser(strings.NewReader(body))}, nil
	})

	facts, err := col.CollectSpec(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	services, versions := socketServices(facts)
	for port, want := range map[int][2]string{
		11434: {"ollama", "0.5.7"},
		4000:  {"litellm", "1.55.3"},
		3000:  {"open-webui", "0.5.20"},
		6277:  {"mcp-inspector", ""},
	} {
		if services[port] != want[0] || versions[port] != want[1] {
			t.Fatalf("port %d = %s %q, want %s %q", port, services[port], versions[port], want[0], want[1])
		}
	}
	for _, port := range []int{8000, 8080} {
		if _, ok := core.AIServiceBySlug(services[port]); ok {
			t.Fatalf("port %d attributed to %s", port, services[port])
		}
	}
	slices.Sort(gets)
	if want := []string{"11434/api/version", "3000/api/config", "8080/api/config"}; !slices.Equal(gets, want) {
		t.Fatalf("GET requests = %v, want %v", gets, want)
	}
}

func socketServices(facts []core.Fact) (services map[int]string, versions map[int]string) {
	services, versions = map[int]string{}, map[int]string{}
	for _, f := range facts {
		if f.Kind != "host.socket" {
			continue
		}
		port := f.Data["port"].(int)
		services[port], _ = f.Data["service"].(string)
		versions[port], _ = f.Data["version"].(string)
	}
	return services, versions
}
