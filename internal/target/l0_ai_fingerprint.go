package target

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// classifyAIServicePort identifies a self-hosted AI service at L0 from data L0 already collects: the open port and
// the headers of its existing HEAD request. It sends nothing new. Only ports unique to one service
// (Ollama 11434, MCP Inspector 6274/6277) or an explicit LiteLLM response header identify a service.
func classifyAIServicePort(port int, hdr http.Header) (core.AIService, bool) {
	if hdr != nil && strings.TrimSpace(hdr.Get("X-Litellm-Version")) != "" {
		return core.AIServiceBySlug("litellm")
	}
	return core.AIServiceForProcess("", port)
}

// aiVersionPattern accepts release versions such as 1.55.3, v0.6.5, 0.6.3.post1 and 1.2.0-rc1.
var aiVersionPattern = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+){0,3}([.+-][0-9A-Za-z]+){0,3}$`)

// normalizeAIVersion returns raw without a leading "v", or "" when raw is not a release version.
func normalizeAIVersion(raw string) string {
	v := strings.TrimSpace(raw)
	if len(v) > 40 || !aiVersionPattern.MatchString(v) {
		return ""
	}
	return strings.TrimPrefix(v, "v")
}

// aiVersionFromHeader returns the version svc reports in the headers of the existing HEAD response.
func aiVersionFromHeader(svc core.AIService, hdr http.Header) string {
	if hdr == nil || svc.Slug != "litellm" {
		return ""
	}
	return normalizeAIVersion(hdr.Get("X-Litellm-Version"))
}

// aiVersionEndpoint is an unauthenticated endpoint whose JSON response carries the service version in "version".
type aiVersionEndpoint struct {
	slug string
	path string
	// identifies reports whether a response names the service. Endpoints with it may be asked on the
	// service's default ports before the port is attributed to any service.
	identifies func(body map[string]any) bool
}

var aiVersionEndpoints = []aiVersionEndpoint{
	{slug: "ollama", path: "/api/version"},
	{slug: "open-webui", path: "/api/config", identifies: func(body map[string]any) bool {
		// WEBUI_NAME is "Open WebUI", or a custom name suffixed with " (Open WebUI)".
		name, _ := body["name"].(string)
		return strings.Contains(name, "Open WebUI")
	}},
}

// maxAIVersionBody bounds the JSON read from a version endpoint.
const maxAIVersionBody = 64 << 10

// probeAIVersion sends the opt-in version requests for one open HTTP port. A port already attributed to a service
// is asked only that service's endpoint; an unattributed port is asked only endpoints that identify their service,
// and only on that service's default ports. It returns the service and version, or nil when nothing matched.
func probeAIVersion(ctx context.Context, doer HTTPDoer, origin string, port int, known *core.AIService, timeout time.Duration) (*core.AIService, string) {
	for _, ep := range aiVersionEndpoints {
		svc, ok := core.AIServiceBySlug(ep.slug)
		if !ok {
			continue
		}
		if known != nil {
			if known.Slug != ep.slug {
				continue
			}
		} else if ep.identifies == nil || !slices.Contains(svc.Ports, port) {
			continue
		}
		body, ok := getAIVersionJSON(ctx, doer, origin+ep.path, timeout)
		if !ok {
			continue
		}
		if known == nil && !ep.identifies(body) {
			continue
		}
		raw, _ := body["version"].(string)
		return &svc, normalizeAIVersion(raw)
	}
	return nil, ""
}

// getAIVersionJSON performs one redirect-free GET and decodes a bounded JSON object from a 200 response.
func getAIVersionJSON(ctx context.Context, doer HTTPDoer, rawURL string, timeout time.Duration) (map[string]any, bool) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, false
	}
	req.Header.Set("User-Agent", "KYUU-BlueTeam-Defender/1.0 (Passive-Audit)")
	req.Header.Set("Accept", "application/json")
	resp, err := doer.Do(req)
	if err != nil || resp == nil {
		return nil, false
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxAIVersionBody))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}
	var body map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAIVersionBody)).Decode(&body); err != nil {
		return nil, false
	}
	return body, true
}
