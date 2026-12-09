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
  gateway:
    image: ghcr.io/berriai/litellm:main-stable
    env_file: .env
    environment:
      STORE_MODEL_IN_DB: true
      LITELLM_MASTER_KEY: kyuu_synth_master
  app:
    image: node:20-alpine
    environment:
      - ENABLE_SIGNUP=true
`
	entries := collectors.ParseComposeFile("/srv/ai/compose.yml", compose)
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
	if g := byName["gateway"]; g.AIEnvComplete || g.AIConfig["STORE_MODEL_IN_DB"] != "true" {
		t.Fatalf("gateway with env_file must be incomplete: %+v", g)
	}
	if a := byName["app"]; a.AIConfig != nil {
		t.Fatalf("non-AI image got settings: %+v", a.AIConfig)
	}
}
