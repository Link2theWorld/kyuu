package collectors_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/collectors"
)

func TestComposeAIServiceSettings(t *testing.T) {
	compose := `
services:
  webui:
    image: ghcr.io/open-webui/open-webui:main
    environment:
      - ENABLE_SIGNUP=true
      - DEFAULT_USER_ROLE=user
      - WEBUI_SECRET_KEY=kyuu_synth_webui_secret
    volumes:
      - webui:/app/backend/data
      - /srv/ai/models:/models:ro
      - /cache
      - type: volume
        source: more
        target: /more
  gateway:
    image: ghcr.io/berriai/litellm:main-stable
    env_file: .env
    environment:
      LITELLM_MASTER_KEY: kyuu_synth_master
  app:
    image: node:20-alpine
    environment:
      - ENABLE_SIGNUP=true
`
	entries, err := collectors.ParseComposeFile("/srv/ai/compose.yml", compose)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]collectors.ContainerRuntimeEntry{}
	for _, e := range entries {
		byName[e.Name] = e
		if strings.Contains(fmt.Sprint(e.AIConfig), "kyuu_synth_") {
			t.Fatalf("secret value kept for %s: %v", e.Name, e.AIConfig)
		}
	}
	if w := byName["webui"]; !w.AIEnvComplete || w.AIConfig["ENABLE_SIGNUP"] != "true" || w.AIConfig["DEFAULT_USER_ROLE"] != "user" {
		t.Fatalf("webui = %+v", w)
	}
	if got := fmt.Sprint(byName["webui"].MountPoints); got != "[/app/backend/data /models /cache /more]" {
		t.Errorf("mount points = %s", got)
	}
	if g := byName["gateway"]; g.AIEnvComplete || g.AIConfig["MASTER_KEY"] != "set" {
		t.Fatalf("gateway with env_file must be incomplete: %+v", g)
	}
	if a := byName["app"]; a.AIConfig != nil {
		t.Fatalf("non-AI image got settings: %+v", a.AIConfig)
	}
}

func TestManifestParsersCoverAIServicePackages(t *testing.T) {
	py := collectors.ParseRequirementsTxt("/srv/ai/requirements.txt",
		"litellm[proxy]==1.55.3\nOpen_WebUI==0.5.20 ; python_version >= '3.11'\nrequests==2.32.3\n")
	want := map[string]string{"litellm": "1.55.3", "open-webui": "0.5.20", "requests": "2.32.3"}
	if len(py) != len(want) {
		t.Fatalf("requirements entries = %+v", py)
	}
	for _, d := range py {
		if d.Ecosystem != "PyPI" || want[d.Package] != d.Version {
			t.Fatalf("unexpected requirements entry %+v", d)
		}
	}

	npm := collectors.ParsePackageJSON("/srv/mcp/package.json", `{
	  "dependencies": {"express": "4.21.2"},
	  "devDependencies": {"@modelcontextprotocol/inspector": "0.14.0", "typescript": "5.6.0"}
	}`)
	got := map[string]string{}
	for _, d := range npm {
		if d.Ecosystem != "npm" || d.Scope != "repo" {
			t.Fatalf("unexpected package.json entry %+v", d)
		}
		got[d.Package] = d.Version
	}
	if got["@modelcontextprotocol/inspector"] != "0.14.0" || got["express"] != "4.21.2" {
		t.Fatalf("package.json entries = %v", got)
	}
	if _, ok := got["typescript"]; ok {
		t.Fatalf("development dependency outside the AI service catalog was kept: %v", got)
	}
}
