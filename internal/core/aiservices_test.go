package core

import "testing"

func TestAIServiceCatalogLookups(t *testing.T) {
	cases := []struct {
		image, slug, version string
	}{
		{"ghcr.io/berriai/litellm:main-v1.55.3", "litellm", "1.55.3"},
		{"ghcr.io/berriai/litellm-database:main-latest", "litellm", ""},
		{"ghcr.io/open-webui/open-webui:v0.6.30", "open-webui", "0.6.30"},
		{"ghcr.io/open-webui/open-webui:main", "open-webui", ""},
		{"ollama/ollama:0.5.7", "ollama", "v0.5.7"},
		{"docker.io/ollama/ollama:latest", "ollama", ""},
		{"vllm/vllm-openai:v0.6.4.post1", "vllm", "0.6.4.post1"},
		{"ghcr.io/open-webui/open-webui@sha256:abcd", "open-webui", ""},
	}
	for _, c := range cases {
		svc, ver, ok := AIPackageFromImage(c.image)
		if !ok || svc.Slug != c.slug || ver != c.version {
			t.Fatalf("AIPackageFromImage(%q) = %s %q %v, want %s %q", c.image, svc.Slug, ver, ok, c.slug, c.version)
		}
	}
	if _, _, ok := AIPackageFromImage("grafana/grafana:11.0.0"); ok {
		t.Fatal("grafana image classified as AI service")
	}

	if svc, ok := AIServiceForProcess("ollama", 0); !ok || svc.Slug != "ollama" {
		t.Fatal("ollama process not identified")
	}
	if svc, ok := AIServiceForProcess("node", 6277); !ok || svc.Slug != "mcp-inspector" {
		t.Fatal("inspector proxy port behind node not identified")
	}
	if _, ok := AIServiceForProcess("grafana-server", 3000); ok {
		t.Fatal("grafana on 3000 classified as AI service")
	}
	if _, ok := AIServiceForProcess("python3", 8000); ok {
		t.Fatal("a generic python app on 8000 must not be assumed to be vLLM")
	}
	if svc, ok := AIServiceForHostname("ollama.example.com"); !ok || svc.Slug != "ollama" {
		t.Fatal("ollama hostname not identified")
	}
	if _, ok := AIServiceForHostname("blog.example.com"); ok {
		t.Fatal("unrelated hostname matched")
	}

	got := PublishedHostPorts([]string{"0.0.0.0:3000->8080/tcp", "127.0.0.1:4000:4000", "11434:11434/tcp", "8080", "[::]:6274->6274/tcp", "9000-9002:9000-9002"})
	want := []int{3000, 4000, 11434, 6274, 9000}
	if len(got) != len(want) {
		t.Fatalf("PublishedHostPorts = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("PublishedHostPorts = %v, want %v", got, want)
		}
	}
}

func TestAIConfigFromEnvKeepsOnlyNormalizedSettings(t *testing.T) {
	got := AIConfigFromEnv("open-webui", []string{
		"ENABLE_SIGNUP=True", "DEFAULT_USER_ROLE=Admin", "WEBUI_SECRET_KEY=kyuu_synth_secret", "WEBUI_AUTH=${WEBUI_AUTH:-true}",
	})
	if len(got) != 2 || got["ENABLE_SIGNUP"] != "true" || got["DEFAULT_USER_ROLE"] != "admin" {
		t.Fatalf("open-webui config = %v", got)
	}
	got = AIConfigFromEnv("litellm", []string{"STORE_MODEL_IN_DB=1", "GENERIC_CLIENT_ID=kyuu_synth_client", "LITELLM_MASTER_KEY=kyuu_synth_key"})
	if len(got) != 2 || got["STORE_MODEL_IN_DB"] != "false" || got["SSO"] != "set" {
		t.Fatalf("litellm config = %v", got)
	}
	if got := AIConfigFromEnv("mcp-inspector", []string{"DANGEROUSLY_OMIT_AUTH=false"}); len(got) != 0 {
		t.Fatalf("explicit false treated as omitted auth: %v", got)
	}
	if got := AIConfigFromEnv("ollama", []string{"OLLAMA_HOST=0.0.0.0"}); got == nil || len(got) != 0 {
		t.Fatalf("known service without checked settings should give an empty map, got %v", got)
	}
}

func TestIsAIServicePackage(t *testing.T) {
	for _, tc := range []struct {
		eco, name string
		want      bool
	}{
		{"PyPI", "litellm", true},
		{"PyPI", "Open_WebUI", true},
		{"pypi", "open-webui", true},
		{"npm", "@modelcontextprotocol/inspector", true},
		{"npm", "@modelcontextprotocol/Inspector", false},
		{"npm", "litellm", false},
		{"PyPI", "requests", false},
		{"Go", "github.com/ollama/ollama", true},
	} {
		if got := IsAIServicePackage(tc.eco, tc.name); got != tc.want {
			t.Errorf("IsAIServicePackage(%q, %q) = %v, want %v", tc.eco, tc.name, got, tc.want)
		}
	}
}
