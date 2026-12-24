package tarpit

import (
	"slices"
	"strings"
	"time"
)

// maxSignUpsKept bounds the registrations remembered for one source.
const maxSignUpsKept = 256

// signUp is an account that a source registered.
type signUp struct {
	at    time.Time
	route uint64 // a form of several steps sends one request to each of its routes
}

// signedUp records a registration that the site accepted and returns how many the source made on the same route within the
// long window. It returns 0 for any other request.
func (w *sourceWindow) signedUp(e *longHorizonProbe, cutoff time.Time) int {
	if !e.field.has(fieldRegisterSubmit) || e.statusReturned < 200 || e.statusReturned >= 400 {
		return 0
	}
	w.signUps = slices.DeleteFunc(w.signUps, func(s signUp) bool { return s.at.Before(cutoff) })
	if len(w.signUps) >= maxSignUpsKept {
		w.signUps = slices.Delete(w.signUps, 0, 1)
	}
	w.signUps = append(w.signUps, signUp{e.ts, e.field.templateKey})
	n := 0
	for _, s := range w.signUps {
		if s.route == e.field.templateKey {
			n++
		}
	}
	return n
}

// What a request of GatewayChange changes.
const (
	ChangeKey      = "key"      // who may use the gateway
	ChangeModel    = "model"    // where it sends requests
	ChangeSettings = "settings" // its other settings
	ChangeTool     = "tool"     // code or a server that it runs
	ChangeTest     = "test"     // nothing for good, but it runs the code or opens the connection in the request
)

// gatewayRoutes lists the routes of AI gateways and chat UIs that only their administrators need. "*" stands for one
// segment. Routes that other sites use for their visitors, such as /user/new, are left out.
var gatewayRoutes = map[string][]string{
	ChangeKey: {
		"/key/generate", "/key/service-account/generate", "/key/update", "/key/bulk_update", "/key/delete", "/key/regenerate",
		"/key/*/regenerate", "/key/block", "/key/unblock", // LiteLLM
	},
	ChangeModel: {
		"/model/new", "/model/update", "/model/delete", "/model/*/update", // LiteLLM
		"/api/channel", "/api/channel/*", // One API, New API
		"/ollama/api/pull", "/ollama/api/create", "/ollama/api/delete", "/api/pull", // Open WebUI, Ollama
		"/v1/load_lora_adapter", "/v1/unload_lora_adapter", // vLLM
	},
	ChangeSettings: {
		"/config/update", "/config/field/update", "/config/field/delete", "/config/callback/delete",
		"/config/pass_through_endpoint", "/config/pass_through_endpoint/*", "/credentials", "/credentials/*",
		"/add/allowed_ip", "/delete/allowed_ip", "/guardrails", "/guardrails/*", // LiteLLM
		"/api/option", "/api/user/manage", // One API, New API
		"/openai/config/update", "/ollama/config/update", "/api/v1/auths/admin/config", "/api/v1/auths/add",
		"/api/v1/configs/import", // Open WebUI
	},
	ChangeTool: {
		"/v1/mcp/server", "/v1/mcp/server/*", // LiteLLM
		"/api/v1/tools/create", "/api/v1/tools/id/*/update", "/api/v1/tools/load/url", "/api/v1/functions/create",
		"/api/v1/functions/id/*/update", "/api/v1/functions/id/*/toggle", "/api/v1/functions/load/url", "/api/v1/functions/sync",
		"/api/v1/pipelines/upload", "/api/v1/pipelines/add", "/api/v1/configs/tool_servers", // Open WebUI
	},
	ChangeTest: {
		"/mcp-rest/test/connection", "/mcp-rest/test/tools/list", "/guardrails/test_custom_code", "/health/test_connection", // LiteLLM
	},
}

// gatewayChanges holds gatewayRoutes by number of segments.
var gatewayChanges = func() map[int][]gatewayRoute {
	out := make(map[int][]gatewayRoute)
	for _, change := range []string{ChangeTest, ChangeKey, ChangeModel, ChangeSettings, ChangeTool} { // /guardrails/* last
		for _, route := range gatewayRoutes[change] {
			segs := strings.Split(route[1:], "/")
			out[len(segs)] = append(out[len(segs)], gatewayRoute{segs, change})
		}
	}
	return out
}()

type gatewayRoute struct {
	segments []string
	change   string
}

// GatewayChange returns what a request changes on an AI gateway or chat UI, or "" if only visitors send such requests.
func GatewayChange(method, path string) string {
	switch strings.ToUpper(method) {
	case "POST", "PUT", "PATCH", "DELETE":
	default:
		return ""
	}
	segs := strings.Split(strings.TrimPrefix(normalizeDetectorRoute(path), "/"), "/")
	for _, r := range gatewayChanges[len(segs)] {
		if slices.EqualFunc(r.segments, segs, func(want, seg string) bool { return want == seg || want == "*" && seg != "" }) {
			return r.change
		}
	}
	return ""
}
