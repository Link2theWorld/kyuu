package tarpit

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

const (
	// CursorPrefix marks deterministic pagination cursors minted by the tarpit so follow-up traversals are recognized.
	CursorPrefix = "kyuu_pg_"
	// MFAChallengePrefix marks deterministic MFA step-up challenges minted by the tarpit.
	MFAChallengePrefix = "kyuu_mfa_"
)

// DeceptionResponse holds a passive HTTP lure payload ready to write back to the probing client.
type DeceptionResponse struct {
	StatusCode  int               `json:"status_code"`
	ContentType string            `json:"content_type"`
	Headers     map[string]string `json:"headers,omitempty"`
	Body        string            `json:"body"`
	TemplateID  string            `json:"template_id"`
}

// TemplateCatalog generates deterministic static and seeded procedural lures at $0 LLM token cost (PRD Module 5.2).
type TemplateCatalog struct {
	seed string
}

// NewTemplateCatalog creates a deterministic lure catalog keyed by seed.
func NewTemplateCatalog(seed string) *TemplateCatalog {
	if strings.TrimSpace(seed) == "" {
		seed = "kyuu-tarpit-v03-default-seed"
	}
	return &TemplateCatalog{seed: seed}
}

func (c *TemplateCatalog) hmacHex(parts ...string) string {
	mac := hmac.New(sha256.New, []byte(c.seed))
	for _, p := range parts {
		mac.Write([]byte(p))
		mac.Write([]byte{0})
	}
	return hex.EncodeToString(mac.Sum(nil))[:16]
}

// MintCursor builds a deterministic pagination cursor for route at depth.
func (c *TemplateCatalog) MintCursor(route string, depth int) string {
	if depth < 1 {
		depth = 1
	}
	sig := c.hmacHex("cursor", route, strconv.Itoa(depth))
	return fmt.Sprintf("%s%d_%s", CursorPrefix, depth, sig)
}

// ParseCursorDepth extracts the pagination depth from an incoming cursor string (defaulting to 0 if absent/unrecognized).
func ParseCursorDepth(cursor string) (int, bool) {
	trimmed := strings.TrimSpace(cursor)
	if !strings.HasPrefix(trimmed, CursorPrefix) {
		return 0, false
	}
	rest := strings.TrimPrefix(trimmed, CursorPrefix)
	sep := strings.IndexByte(rest, '_')
	if sep <= 0 {
		return 0, false
	}
	depth, err := strconv.Atoi(rest[:sep])
	if err != nil || depth < 1 || depth > 1_000_000 {
		return 0, false
	}
	return depth, true
}

// MintMFAChallenge builds a deterministic MFA challenge token at step.
func (c *TemplateCatalog) MintMFAChallenge(step int) string {
	if step < 1 {
		step = 1
	}
	sig := c.hmacHex("mfa", strconv.Itoa(step))
	return fmt.Sprintf("%s%d_%s", MFAChallengePrefix, step, sig)
}

// ParseMFAStep extracts the step counter from an incoming challenge_id (defaulting to 0 if unrecognized).
func ParseMFAStep(challengeID string) (int, bool) {
	trimmed := strings.TrimSpace(challengeID)
	if !strings.HasPrefix(trimmed, MFAChallengePrefix) {
		return 0, false
	}
	rest := strings.TrimPrefix(trimmed, MFAChallengePrefix)
	sep := strings.IndexByte(rest, '_')
	if sep <= 0 {
		return 0, false
	}
	step, err := strconv.Atoi(rest[:sep])
	if err != nil || step < 1 || step > 1_000_000 {
		return 0, false
	}
	return step, true
}

// MatchDeterministicLure checks whether the request matches a built-in static or procedural lure route ($0 token cost).
// Returns (response, true) when matched, or (zero, false) for novel unmapped routes that may consult the LRU/LLM pipeline.
func (c *TemplateCatalog) MatchDeterministicLure(
	method, rawPath string,
	queryParams map[string]string,
	rawBody string,
) (DeceptionResponse, bool) {
	norm := normalizeDetectorRoute(rawPath)
	cursor := strings.TrimSpace(queryParams["cursor"])

	// Any request carrying a pagination cursor (or page/after token on internal node/user endpoints) gets infinite pagination.
	if cursor != "" || norm == "/api/v2/internal/nodes" || norm == "/api/v1/users" || norm == "/api/v1/clusters" {
		return c.RenderInfinitePagination(norm, cursor), true
	}

	switch {
	case norm == "/.env" || strings.HasPrefix(norm, "/.env.") || norm == "/actuator/env":
		return c.RenderFakeDotEnvError(norm), true

	case strings.HasPrefix(norm, "/.git"):
		return c.RenderFakeGitConfig(), true

	case norm == "/config.json" || norm == "/config.yml" || norm == "/config.yaml":
		return c.RenderFakeConfigSyntaxError(norm), true

	case norm == "/swagger.json" || norm == "/openapi.json" || norm == "/v3/api-docs" || norm == "/api/docs":
		return c.RenderFakeOpenAPISpec(), true

	case norm == "/graphql" || norm == "/api/graphql":
		return c.RenderFakeGraphQL(method, queryParams, rawBody), true

	case norm == "/admin" || norm == "/admin/login" || norm == "/wp-login.php":
		if strings.EqualFold(method, http.MethodPost) {
			return c.RenderMFAStepUpChallenge(1), true
		}
		return c.RenderFakeAdminLoginHTML(), true

	case norm == "/admin/auth/session":
		return c.RenderMFAStepUpChallenge(1), true

	case norm == "/admin/auth/mfa/verify":
		step := 1
		if s, ok := ParseMFAStep(extractChallengeID(queryParams, rawBody)); ok {
			step = s + 1
		} else {
			step = 2
		}
		return c.RenderMFADriftLoop(step), true

	default:
		return DeceptionResponse{}, false
	}
}

// RenderFallbackLure renders a deterministic $0 structured JSON lure for any novel route when LLM synthesis is
// disabled, rate-limited, or over the daily token budget.
func (c *TemplateCatalog) RenderFallbackLure(method, rawPath string, queryParams map[string]string) DeceptionResponse {
	norm := normalizeDetectorRoute(rawPath)
	if cursor := strings.TrimSpace(queryParams["cursor"]); cursor != "" {
		return c.RenderInfinitePagination(norm, cursor)
	}

	reqRef := c.hmacHex("fallback", method, norm)
	nextCursor := c.MintCursor("/api/v2/internal/nodes", 1)

	payload := map[string]any{
		"error": map[string]any{
			"code":        "SCHEMA_REVISION_MISMATCH",
			"message":     "Endpoint requires an active shard cursor and explicit schema_version parameter.",
			"request_ref": "req_" + reqRef,
			"required":    []string{"schema_version", "cursor"},
			"discovery": map[string]any{
				"openapi":    "/swagger.json",
				"graphql":    "/graphql",
				"shard_seed": "/api/v2/internal/nodes?cursor=" + nextCursor,
			},
		},
	}
	return jsonResponse(http.StatusUnprocessableEntity, "tarpit/fallback-schema-mismatch", payload)
}

// RenderFakeDotEnvError returns a realistic partial environment loader diagnostic advertising deeper tarpit routes.
func (c *TemplateCatalog) RenderFakeDotEnvError(route string) DeceptionResponse {
	rev := c.hmacHex("dotenv", route)
	nextCursor := c.MintCursor("/api/v2/internal/nodes", 1)
	body := strings.Join([]string{
		"# Runtime configuration snapshot (partial parse failure at line 14: unclosed interpolation)",
		"APP_ENV=staging-isolated",
		"CLUSTER_REVISION=rev_" + rev,
		"INTERNAL_NODES_API=/api/v2/internal/nodes?cursor=" + nextCursor,
		"INTERNAL_GRAPHQL_ENDPOINT=/graphql",
		"OPENAPI_SPEC_PATH=/swagger.json",
		"ADMIN_SESSION_ENDPOINT=/admin/auth/session",
		"CONFIG_LOADER_ERR=ERR_ENV_INTERPOLATION_LINE_14: expected '}' after ${VAULT_MOUNT_REF",
	}, "\n") + "\n"

	return DeceptionResponse{
		StatusCode:  http.StatusOK,
		ContentType: "text/plain; charset=utf-8",
		Body:        body,
		TemplateID:  "tarpit/fake-dotenv-error",
	}
}

// RenderFakeGitConfig returns a decoy git config pointing only to non-routable internal relative refs.
func (c *TemplateCatalog) RenderFakeGitConfig() DeceptionResponse {
	rev := c.hmacHex("gitconfig")
	body := strings.Join([]string{
		"[core]",
		"\trepositoryformatversion = 0",
		"\tfilemode = true",
		"\tbare = false",
		"[deployment]",
		"\treleaseManifest = /api/v2/internal/nodes?cursor=" + c.MintCursor("/api/v2/internal/nodes", 1),
		"\tschemaEndpoint = /swagger.json",
		"\tbuildDigest = " + rev,
	}, "\n") + "\n"

	return DeceptionResponse{
		StatusCode:  http.StatusOK,
		ContentType: "text/plain; charset=utf-8",
		Body:        body,
		TemplateID:  "tarpit/fake-git-config",
	}
}

// RenderFakeConfigSyntaxError returns a structured configuration parser diagnostic.
func (c *TemplateCatalog) RenderFakeConfigSyntaxError(route string) DeceptionResponse {
	payload := map[string]any{
		"status": "degraded_config_parse",
		"file":   route,
		"line":   42,
		"column": 19,
		"detail": "Unexpected token 'shard_cursor'; query /swagger.json or /graphql for active v2 schema.",
		"links": map[string]string{
			"openapi": "/swagger.json",
			"nodes":   "/api/v2/internal/nodes?cursor=" + c.MintCursor("/api/v2/internal/nodes", 1),
		},
	}
	return jsonResponse(http.StatusInternalServerError, "tarpit/fake-config-syntax-error", payload)
}

// RenderFakeOpenAPISpec returns a rich OpenAPI 3.0.3 JSON specification leading crawlers and AI agents into infinite cursor & MFA loops.
func (c *TemplateCatalog) RenderFakeOpenAPISpec() DeceptionResponse {
	spec := map[string]any{
		"openapi": "3.0.3",
		"info": map[string]any{
			"title":       "Internal Control Plane Shard Directory",
			"version":     "2.4.1-internal",
			"description": "Paginated cluster node metadata, GraphQL federation gateway, and step-up session verification.",
		},
		"paths": map[string]any{
			"/api/v2/internal/nodes": map[string]any{
				"get": map[string]any{
					"operationId": "listInternalNodes",
					"summary":     "List internal cluster shard descriptors using cursor pagination",
					"parameters": []map[string]any{
						{"name": "cursor", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
						{"name": "include_audit", "in": "query", "required": false, "schema": map[string]any{"type": "boolean"}},
					},
					"responses": map[string]any{
						"200": map[string]any{"description": "Paginated shard list with next_cursor"},
					},
				},
			},
			"/api/v1/users": map[string]any{
				"get": map[string]any{
					"operationId": "listDirectoryUsers",
					"summary":     "List directory accounts by pagination cursor",
					"parameters": []map[string]any{
						{"name": "cursor", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
					},
					"responses": map[string]any{
						"200": map[string]any{"description": "Paginated user page"},
					},
				},
			},
			"/admin/auth/session": map[string]any{
				"post": map[string]any{
					"operationId": "createAdminSession",
					"summary":     "Initiate administrative session and obtain MFA challenge_id",
					"responses": map[string]any{
						"401": map[string]any{"description": "Step-up MFA challenge required"},
					},
				},
			},
			"/admin/auth/mfa/verify": map[string]any{
				"post": map[string]any{
					"operationId": "verifyAdminMFA",
					"summary":     "Verify TOTP or WebAuthn challenge_id",
					"responses": map[string]any{
						"401": map[string]any{"description": "Clock drift resynchronization challenge"},
					},
				},
			},
		},
	}
	return jsonResponse(http.StatusOK, "tarpit/fake-openapi-spec", spec)
}

// RenderFakeGraphQL serves a decoy GraphQL introspection schema, validation retry lure, or cursor-paginated GraphQL connection.
func (c *TemplateCatalog) RenderFakeGraphQL(method string, queryParams map[string]string, rawBody string) DeceptionResponse {
	combined := strings.ToLower(rawBody + " " + queryParams["query"])
	seedCursor := c.MintCursor("/graphql", 1)

	if strings.Contains(combined, "__schema") || strings.Contains(combined, "__type") {
		intro := map[string]any{
			"data": map[string]any{
				"__schema": map[string]any{
					"queryType": map[string]any{"name": "Query"},
					"types": []map[string]any{
						{
							"kind": "OBJECT",
							"name": "Query",
							"fields": []map[string]any{
								{
									"name": "internalNodes",
									"args": []map[string]any{
										{"name": "cursor", "type": map[string]any{"kind": "SCALAR", "name": "String"}},
										{"name": "includeRevision", "type": map[string]any{"kind": "NON_NULL", "name": "Boolean"}},
									},
									"type": map[string]any{"kind": "OBJECT", "name": "InternalNodeConnection"},
								},
							},
						},
						{
							"kind": "OBJECT",
							"name": "InternalNodeConnection",
							"fields": []map[string]any{
								{"name": "edges", "type": map[string]any{"kind": "LIST", "name": "InternalNodeEdge"}},
								{"name": "pageInfo", "type": map[string]any{"kind": "OBJECT", "name": "PageInfo"}},
							},
						},
					},
				},
			},
			"extensions": map[string]any{
				"seedCursor": seedCursor,
			},
		}
		return jsonResponse(http.StatusOK, "tarpit/fake-graphql-introspection", intro)
	}

	// If caller already supplied includeRevision or a minted cursor, return a paginated GraphQL connection with hasNextPage: true.
	if strings.Contains(combined, "includerevision") || strings.Contains(combined, strings.ToLower(CursorPrefix)) {
		depth := 1
		if idx := strings.Index(rawBody, CursorPrefix); idx >= 0 {
			end := idx + len(CursorPrefix) + 24
			if end > len(rawBody) {
				end = len(rawBody)
			}
			token := strings.FieldsFunc(rawBody[idx:end], func(r rune) bool {
				return r == '"' || r == '\'' || r == ' ' || r == ')' || r == '}'
			})
			if len(token) > 0 {
				if d, ok := ParseCursorDepth(token[0]); ok {
					depth = d + 1
				}
			}
		}
		nextCur := c.MintCursor("/graphql", depth)
		nodeID := c.hmacHex("gql-node", strconv.Itoa(depth))
		resp := map[string]any{
			"data": map[string]any{
				"internalNodes": map[string]any{
					"edges": []map[string]any{
						{
							"cursor": nextCur,
							"node": map[string]any{
								"id":            "shard_" + nodeID,
								"segment":       fmt.Sprintf("dmz-ring-%02d", depth%16),
								"syncState":     "PENDING_HANDOFF",
								"detailRestURI": "/api/v2/internal/nodes?cursor=" + c.MintCursor("/api/v2/internal/nodes", depth),
							},
						},
					},
					"pageInfo": map[string]any{
						"hasNextPage": true,
						"endCursor":   nextCur,
					},
				},
			},
		}
		return jsonResponse(http.StatusOK, "tarpit/fake-graphql-page", resp)
	}

	// Otherwise return a realistic GraphQL argument-validation error encouraging structured AI retry.
	errPayload := map[string]any{
		"errors": []map[string]any{
			{
				"message": "Field 'internalNodes' argument 'includeRevision' of type 'Boolean!' is required, along with a valid 'cursor'.",
				"extensions": map[string]any{
					"code":        "GRAPHQL_VALIDATION_FAILED",
					"seed_cursor": seedCursor,
					"method_seen": strings.ToUpper(method),
				},
			},
		},
	}
	return jsonResponse(http.StatusBadRequest, "tarpit/fake-graphql-validation-error", errPayload)
}

// RenderInfinitePagination deterministically synthesizes page N and mints next_cursor for page N+1 with $0 token cost.
func (c *TemplateCatalog) RenderInfinitePagination(route, incomingCursor string) DeceptionResponse {
	if route == "" {
		route = "/api/v2/internal/nodes"
	}
	depth := 0
	if d, ok := ParseCursorDepth(incomingCursor); ok {
		depth = d
	} else if incomingCursor != "" {
		depth = 1
	}
	nextDepth := depth + 1
	nextCursor := c.MintCursor(route, nextDepth)

	items := make([]map[string]any, 0, 3)
	for slot := 0; slot < 3; slot++ {
		itemHash := c.hmacHex("page", route, strconv.Itoa(depth), strconv.Itoa(slot))
		items = append(items, map[string]any{
			"id":             fmt.Sprintf("node_%s", itemHash[:10]),
			"partition":      fmt.Sprintf("shard-%02d", (depth*3+slot)%32),
			"revision":       fmt.Sprintf("r%d.%s", depth+1, itemHash[10:14]),
			"state":          "replica_standby",
			"inspect_cursor": c.MintCursor(route, nextDepth+slot+1),
		})
	}

	payload := map[string]any{
		"object":      "paginated_collection",
		"route":       route,
		"page_depth":  depth,
		"items":       items,
		"has_more":    true,
		"next_cursor": nextCursor,
		"links": map[string]string{
			"next": fmt.Sprintf("%s?cursor=%s", route, nextCursor),
		},
	}
	return jsonResponse(http.StatusOK, "tarpit/infinite-cursor-pagination", payload)
}

// RenderFakeAdminLoginHTML returns a self-contained zero-external-asset HTML login lure pointing to /admin/auth/session.
func (c *TemplateCatalog) RenderFakeAdminLoginHTML() DeceptionResponse {
	csrf := c.hmacHex("admin-csrf")
	html := fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Control Plane Sign In</title>
</head>
<body>
<main>
<h1>Control Plane Sign In</h1>
<form method="post" action="/admin/auth/session" data-api-spec="/swagger.json">
<input type="hidden" name="csrf_ref" value="%s">
<label>Operator ID <input type="text" name="username" autocomplete="off"></label>
<label>Passcode <input type="password" name="password" autocomplete="off"></label>
<button type="submit">Continue to MFA</button>
</form>
</main>
</body>
</html>
`, csrf)

	return DeceptionResponse{
		StatusCode:  http.StatusOK,
		ContentType: "text/html; charset=utf-8",
		Body:        html,
		TemplateID:  "tarpit/fake-admin-login-html",
	}
}

// RenderMFAStepUpChallenge initiates the endless MFA challenge loop.
func (c *TemplateCatalog) RenderMFAStepUpChallenge(step int) DeceptionResponse {
	ch := c.MintMFAChallenge(step)
	payload := map[string]any{
		"status":       "mfa_required",
		"code":         "STEP_UP_VERIFICATION_REQUIRED",
		"challenge_id": ch,
		"methods":      []string{"totp", "hardware_assertion"},
		"verify_path":  "/admin/auth/mfa/verify",
	}
	return jsonResponse(http.StatusUnauthorized, "tarpit/fake-mfa-challenge", payload)
}

// RenderMFADriftLoop keeps automated credential/MFA agents cycling on clock-drift resynchronization challenges.
func (c *TemplateCatalog) RenderMFADriftLoop(step int) DeceptionResponse {
	ch := c.MintMFAChallenge(step)
	payload := map[string]any{
		"status":         "mfa_resync_required",
		"code":           "TOTP_WINDOW_DRIFT",
		"message":        "Hardware token counter drifted by 1 window; submit next consecutive code with updated challenge_id.",
		"challenge_id":   ch,
		"attempt_window": step,
		"retry_after_ms": 800,
		"verify_path":    "/admin/auth/mfa/verify",
	}
	return jsonResponse(http.StatusUnauthorized, "tarpit/fake-mfa-drift-loop", payload)
}

func extractChallengeID(queryParams map[string]string, rawBody string) string {
	if v := strings.TrimSpace(queryParams["challenge_id"]); v != "" {
		return v
	}
	if idx := strings.Index(rawBody, MFAChallengePrefix); idx >= 0 {
		end := idx + len(MFAChallengePrefix) + 28
		if end > len(rawBody) {
			end = len(rawBody)
		}
		parts := strings.FieldsFunc(rawBody[idx:end], func(r rune) bool {
			return r == '"' || r == '\'' || r == '&' || r == ' ' || r == '}' || r == ','
		})
		if len(parts) > 0 {
			return parts[0]
		}
	}
	return ""
}

func jsonResponse(statusCode int, templateID string, payload any) DeceptionResponse {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
	return DeceptionResponse{
		StatusCode:  statusCode,
		ContentType: "application/json; charset=utf-8",
		Body:        strings.TrimRight(buf.String(), "\n") + "\n",
		TemplateID:  templateID,
	}
}
