package tarpit

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"net/http"
	"strconv"
	"strings"
)

// DeceptionResponse holds a passive HTTP lure payload ready to write back to the probing client.
type DeceptionResponse struct {
	StatusCode  int               `json:"status_code"`
	ContentType string            `json:"content_type"`
	Headers     map[string]string `json:"headers,omitempty"`
	Body        string            `json:"body"`
	TemplateID  string            `json:"template_id"`

	// sessionCookie is set only by an accepted console sign-in.
	sessionCookie *http.Cookie
}

// TemplateCatalog generates deterministic static and seeded procedural lures at $0 LLM token cost.
type TemplateCatalog struct {
	key        []byte
	site       site
	look       *Look // of the website that this deployment stands next to, or nil
	cursors    tokenCodec
	challenges tokenCodec
}

// NewTemplateCatalog creates a deterministic lure catalog keyed by seed. An empty seed selects a random one:
// a built-in default would give every deployment the same tokens and wording.
func NewTemplateCatalog(seed string) *TemplateCatalog {
	if strings.TrimSpace(seed) == "" {
		seed = RandomSeed()
	}
	c := &TemplateCatalog{key: []byte(seed)}
	codec := func(label string, prefixes ...string) tokenCodec {
		return newTokenCodec(c.key, label, c.pick(label+"-prefix", prefixes...),
			tokenEncodings[c.num(label, "encoding")%uint64(len(tokenEncodings))],
			8+int(c.num(label, "length")%9), counterPayloadLen)
	}
	c.cursors = codec("cursor", "", "", "", "c_", "cur_", "pt_", "p1_", "n_")
	c.challenges = codec("challenge", "", "", "", "ch_", "mfa_", "tx_", "v_", "st_")
	c.site = c.newSite()
	return c
}

func (c *TemplateCatalog) derive(parts ...string) []byte {
	mac := hmac.New(sha256.New, c.key)
	for _, p := range parts {
		mac.Write([]byte(p))
		mac.Write([]byte{0})
	}
	return mac.Sum(nil)
}

func (c *TemplateCatalog) hmacHex(parts ...string) string {
	return hex.EncodeToString(c.derive(parts...))[:16]
}

// MintCursor builds a deterministic pagination cursor for route at depth.
func (c *TemplateCatalog) MintCursor(route string, depth int) string {
	return c.cursors.mint(counterPayload(uint16(c.num("cursor-route", route)), depth))
}

// ParseCursorDepth returns the pagination depth of a cursor minted by this deployment. Cursors of other
// deployments and forged or altered cursors are rejected.
func (c *TemplateCatalog) ParseCursorDepth(cursor string) (int, bool) {
	payload, ok := c.cursors.parse(strings.TrimSpace(cursor))
	if !ok {
		return 0, false
	}
	return counterFromPayload(payload)
}

// MintMFAChallenge builds a deterministic MFA challenge token at step.
func (c *TemplateCatalog) MintMFAChallenge(step int) string {
	return c.challenges.mint(counterPayload(uint16(c.num("challenge-step")), step))
}

// ParseMFAStep returns the step of an MFA challenge minted by this deployment.
func (c *TemplateCatalog) ParseMFAStep(challengeID string) (int, bool) {
	payload, ok := c.challenges.parse(strings.TrimSpace(challengeID))
	if !ok {
		return 0, false
	}
	return counterFromPayload(payload)
}

// findCursor returns the first cursor of this deployment in the query values or body.
func (c *TemplateCatalog) findCursor(queryParams map[string]string, rawBody string) (token string, depth int) {
	return findCounter(c.cursors, queryParams, rawBody)
}

// findChallenge returns the first MFA challenge of this deployment in the query values or body.
func (c *TemplateCatalog) findChallenge(queryParams map[string]string, rawBody string) (token string, step int) {
	return findCounter(c.challenges, queryParams, rawBody)
}

func findCounter(codec tokenCodec, queryParams map[string]string, rawBody string) (string, int) {
	token, payload, ok := codec.find(queryParams, rawBody)
	if !ok {
		return "", 0
	}
	n, _ := counterFromPayload(payload)
	return token, n
}

// MatchDeterministicLure checks whether the request matches a built-in static or procedural lure route ($0 token cost).
// Returns (response, true) when matched, or (zero, false) for a plausible API route without a template, which may
// consult the LRU/LLM pipeline. A path no ordinary API would route gets the framework's 404.
func (c *TemplateCatalog) MatchDeterministicLure(
	method, rawPath string,
	queryParams map[string]string,
	rawBody string,
) (DeceptionResponse, bool) {
	norm := normalizeDetectorRoute(rawPath)
	isRead := method == "" || strings.EqualFold(method, http.MethodGet) || strings.EqualFold(method, http.MethodHead)
	s := &c.site
	if isRead {
		if page, ok := c.look.page(rawPath); ok {
			return page, true
		}
	}

	switch {
	case norm == "/":
		return c.RenderRoot(), true

	case norm == "/robots.txt":
		return c.RenderRobots(), true

	case norm == "/.env" || (envVariants[norm] && c.exists(norm, routeExistsPercent)):
		return c.RenderFakeDotEnvError(norm), true

	case norm == "/actuator/env" && c.exists(norm, routeExistsPercent):
		return c.RenderActuatorEnv(), true

	case norm == "/.git/config":
		return c.RenderFakeGitConfig(), true

	case norm == "/.git/head":
		return textResponse("tarpit/fake-git-head", "ref: refs/heads/"+c.gitBranch()+"\n"), true

	case norm == s.configRoute:
		return c.RenderFakeConfigSyntaxError(norm), true

	case norm == s.docsRoute:
		return c.RenderFakeOpenAPISpec(), true

	case norm == s.graphqlRoute:
		return c.RenderFakeGraphQL(method, queryParams, rawBody), true

	case norm == s.verifyRoute:
		// An unknown or missing challenge restarts the loop.
		_, step := c.findChallenge(queryParams, rawBody)
		return c.RenderMFADriftLoop(step + 1), true

	case c.isLoginRoute(norm):
		if isRead {
			return c.renderSignIn(norm), true
		}
		return c.RenderMFAStepUpChallenge(1), true

	case isRead && (norm == s.primary.route || norm == s.secondary.route):
		return c.renderCollection(norm, queryParams, rawBody), true

	case norm != s.primary.route && norm != s.secondary.route && !c.routeExists(norm):
		return c.RenderNotFound(method, rawPath), true
	}

	// A cursor of this deployment opens pagination on any route that exists, so the hint in an error answer
	// also works behind a reverse proxy that forwards a single prefix.
	if _, depth := c.findCursor(queryParams, rawBody); depth > 0 {
		return c.RenderInfinitePagination(norm, depth), true
	}
	return DeceptionResponse{}, false
}

// RenderNotFound renders the framework's default answer to an unrouted path.
func (c *TemplateCatalog) RenderNotFound(method, rawPath string) DeceptionResponse {
	m := strings.ToUpper(truncateUTF8(method, 16))
	if m == "" {
		m = http.MethodGet
	}
	contentType, body := c.site.fw.notFound(m, escapeRequestPath(rawPath))
	if c.look != nil && c.look.Missing != nil {
		contentType, body = c.look.Missing.ContentType, c.look.Missing.Body
	}
	return DeceptionResponse{StatusCode: http.StatusNotFound, ContentType: contentType, Body: body, TemplateID: "tarpit/not-found"}
}

// renderFailure renders fl in the framework's error envelope.
func (c *TemplateCatalog) renderFailure(templateID string, fl failure) DeceptionResponse {
	if fl.status == 0 {
		fl.status = c.site.fw.status(fl.kind)
	}
	resp := c.jsonResponse(fl.status, templateID, c.site.fw.body(fl))
	if fl.status == http.StatusUnauthorized {
		resp.Headers = map[string]string{"WWW-Authenticate": "Bearer"}
	}
	return resp
}

func (c *TemplateCatalog) jsonResponse(statusCode int, templateID string, payload any) DeceptionResponse {
	return DeceptionResponse{
		StatusCode:  statusCode,
		ContentType: c.site.fw.jsonType,
		Body:        c.site.fw.encode(payload),
		TemplateID:  templateID,
	}
}

func textResponse(templateID, body string) DeceptionResponse {
	return DeceptionResponse{
		StatusCode:  http.StatusOK,
		ContentType: "text/plain; charset=utf-8",
		Body:        body,
		TemplateID:  templateID,
	}
}

func (c *TemplateCatalog) htmlResponse(statusCode int, templateID, body string) DeceptionResponse {
	return DeceptionResponse{
		StatusCode:  statusCode,
		ContentType: "text/html; charset=utf-8",
		Headers:     map[string]string{"Content-Security-Policy": c.site.htmlCSP},
		Body:        body,
		TemplateID:  templateID,
	}
}

// cursorURL returns route with a cursor for depth in this deployment's cursor parameter.
func (c *TemplateCatalog) cursorURL(route string, depth int) string {
	return route + "?" + c.site.cursorParam + "=" + c.MintCursor(route, depth)
}

// docsHint and exampleHint point a client deeper. Field names differ per deployment.
func (c *TemplateCatalog) docsHint() kv {
	return kv{c.site.key(c.pick("docs-key", "docs", "documentation", "documentation_url", "help", "reference", "spec", "see")), c.site.docsRoute}
}

func (c *TemplateCatalog) exampleHint(route string) kv {
	return kv{c.site.key(c.pick("example-key", "example", "sample", "try", "href", "first_page", "start", "usage")), c.cursorURL(route, 1)}
}

// RenderFallbackLure renders a deterministic $0 error for a plausible route without a template, used when LLM
// synthesis is disabled, rate-limited, or over the daily token budget. Status, envelope, wording, and field names
// depend on the deployment and the route family.
func (c *TemplateCatalog) RenderFallbackLure(method, rawPath string, queryParams map[string]string) DeceptionResponse {
	norm := normalizeDetectorRoute(rawPath)
	shape, _, ok := routeShape(norm)
	if !ok {
		return c.RenderNotFound(method, rawPath)
	}
	if _, depth := c.findCursor(queryParams, ""); depth > 0 {
		return c.RenderInfinitePagination(norm, depth)
	}
	verb := strings.ToUpper(truncateUTF8(method, 16))
	n := c.num("fallback", verb, shape) % 100
	switch {
	case n < 25:
		return c.renderFailure("tarpit/fallback-unauthenticated", failure{kind: failUnauthenticated,
			extra: obj{{c.site.key(c.pick("login-key", "login_url", "sign_in", "auth_url", "authenticate_at", "session_url")), c.site.sessionRoute}}})
	case n < 38:
		return c.renderFailure("tarpit/fallback-forbidden", failure{kind: failForbidden, extra: obj{c.docsHint()}})
	}
	return c.renderFailure("tarpit/fallback-schema-mismatch", failure{kind: failMissingParam, param: c.site.cursorParam,
		extra: obj{c.exampleHint(norm), c.docsHint()}})
}

// RenderRoot answers "/" with the sign-in page or a small API index, depending on the deployment.
func (c *TemplateCatalog) RenderRoot() DeceptionResponse {
	if c.num("root")%2 == 0 {
		return c.renderSignIn("/")
	}
	return c.jsonResponse(http.StatusOK, "tarpit/api-index", obj{
		{c.pick("index-name", "name", "service", "application", "app"), c.site.product + " API"},
		{"version", c.site.version},
		c.docsHint(),
	})
}

// RenderRobots lists the sign-in and API paths that lead into the other lures.
func (c *TemplateCatalog) RenderRobots() DeceptionResponse {
	lines := []string{"Disallow: /admin", "Disallow: " + c.site.primary.route, "Disallow: " + c.site.docsRoute, "Disallow: " + c.site.graphqlRoute}
	lines = c.sample("robots", lines, 2+int(c.num("robots-width")%3))
	return textResponse("tarpit/robots", "User-agent: *\n"+strings.Join(lines, "\n")+"\n")
}

func (c *TemplateCatalog) gitBranch() string {
	return c.pick("git-branch", "main", "master", "develop", "release", "production")
}

func (c *TemplateCatalog) primaryEnvName() string {
	return strings.ToUpper(c.site.primary.plural) + "_" + c.pick("env-feed", "SYNC_URL", "ENDPOINT", "API_PATH", "FEED_URL", "SOURCE", "API")
}

// RenderFakeDotEnvError returns an environment file that names the other lure routes and holds no credential.
func (c *TemplateCatalog) RenderFakeDotEnvError(route string) DeceptionResponse {
	lines := []string{
		c.pick("env-mode-key", "APP_ENV", "NODE_ENV", "ENVIRONMENT", "DEPLOY_ENV", "STAGE") + "=" + c.pick("env-mode", "production", "staging", "prod", "preprod"),
		c.pick("env-log-key", "LOG_LEVEL", "LOGLEVEL", "APP_LOG_LEVEL") + "=" + c.pick("env-log", "info", "warn", "warning", "error"),
		c.pick("env-port-key", "PORT", "APP_PORT", "HTTP_PORT", "LISTEN_PORT") + "=" + strconv.Itoa(3000+int(c.num("env-port")%6000)),
		c.pick("env-rev-key", "RELEASE", "BUILD_SHA", "GIT_COMMIT", "REVISION", "APP_RELEASE") + "=" + c.hmacHex("dotenv", route),
		c.primaryEnvName() + "=" + c.cursorURL(c.site.primary.route, 1),
		c.pick("env-graphql-key", "GRAPHQL_PATH", "GRAPHQL_ENDPOINT", "GQL_URL", "GRAPHQL_URL") + "=" + c.site.graphqlRoute,
		c.pick("env-docs-key", "OPENAPI_PATH", "API_DOCS_URL", "SPEC_PATH", "DOCS_URL", "SWAGGER_PATH") + "=" + c.site.docsRoute,
		c.pick("env-login-key", "ADMIN_LOGIN_PATH", "AUTH_URL", "LOGIN_URL", "SESSION_ENDPOINT", "SIGNIN_PATH") + "=" + c.site.sessionRoute,
		c.pick("env-tz-key", "TZ", "TIMEZONE", "APP_TIMEZONE") + "=" + c.pick("env-tz", "UTC", "Etc/UTC", "Europe/Berlin", "America/Chicago"),
		c.pick("env-cache-key", "CACHE_TTL", "CACHE_TTL_SECONDS", "HTTP_CACHE_TTL") + "=" + strconv.Itoa(60*(1+int(c.num("env-cache")%30))),
	}
	return textResponse("tarpit/fake-dotenv-error", strings.Join(c.shuffle("env-order", lines), "\n")+"\n")
}

// RenderActuatorEnv renders the documented Spring Boot Actuator env shape with masked values.
func (c *TemplateCatalog) RenderActuatorEnv() DeceptionResponse {
	property := func(name, value string) kv { return kv{name, obj{{"value", value}}} }
	resp := c.jsonResponse(http.StatusOK, "tarpit/fake-actuator-env", obj{
		{"activeProfiles", []string{c.pick("env-mode", "production", "staging", "prod", "preprod")}},
		{"propertySources", []any{
			obj{{"name", "server.ports"}, {"properties", obj{{"local.server.port", obj{{"value", 3000 + c.num("env-port")%6000}}}}}},
			obj{{"name", "systemEnvironment"}, {"properties", obj{
				property(c.primaryEnvName(), c.cursorURL(c.site.primary.route, 1)),
				property(c.pick("env-docs-key", "OPENAPI_PATH", "API_DOCS_URL", "SPEC_PATH", "DOCS_URL", "SWAGGER_PATH"), c.site.docsRoute),
				property("SPRING_DATASOURCE_PASSWORD", "******"),
			}}},
		}},
	})
	resp.ContentType = "application/vnd.spring-boot.actuator.v3+json"
	return resp
}

// RenderFakeGitConfig returns a git config whose extra section names the other lure routes.
func (c *TemplateCatalog) RenderFakeGitConfig() DeceptionResponse {
	branch := c.gitBranch()
	body := strings.Join([]string{
		"[core]",
		"\trepositoryformatversion = 0",
		"\tfilemode = true",
		"\tbare = false",
		"\tlogallrefupdates = true",
		"[branch \"" + branch + "\"]",
		"\tremote = origin",
		"\tmerge = refs/heads/" + branch,
		"[" + c.pick("git-section", "deploy", "release", "ci", "build", "publish", "pipeline") + "]",
		"\t" + c.pick("git-feed", "manifest", "source", "feed", "inventory", "upstream", "target") + " = " + c.cursorURL(c.site.primary.route, 1),
		"\t" + c.pick("git-spec", "schema", "spec", "openapi", "contract", "docs") + " = " + c.site.docsRoute,
		"\t" + c.pick("git-rev", "commit", "last", "digest", "revision", "ref") + " = " + c.hmacHex("gitconfig"),
	}, "\n") + "\n"
	return textResponse("tarpit/fake-git-config", body)
}

// RenderFakeConfigSyntaxError returns a front-end runtime configuration that names the other lure routes.
func (c *TemplateCatalog) RenderFakeConfigSyntaxError(route string) DeceptionResponse {
	k := c.site.key
	fields := obj{
		{c.pick("cfg-name", "name", "app", "title", "service"), c.site.product},
		{"version", c.site.version},
		{k(c.pick("cfg-api", "api_base", "api_url", "base_path", "api_root", "backend")), c.site.apiPrefix},
		{k(c.pick("cfg-docs", "docs_url", "openapi_url", "schema_url", "spec_url")), c.site.docsRoute},
		{k(c.pick("cfg-graphql", "graphql_url", "graphql_path", "gql_endpoint")), c.site.graphqlRoute},
		{k(c.pick("cfg-login", "login_url", "auth_path", "sign_in_url", "session_url")), c.site.sessionRoute},
		{k(c.site.primary.plural + "_" + c.pick("cfg-feed", "url", "feed", "endpoint", "source")), c.cursorURL(c.site.primary.route, 1)},
	}
	if strings.HasSuffix(route, ".json") {
		return c.jsonResponse(http.StatusOK, "tarpit/fake-config-syntax-error", fields)
	}
	var b strings.Builder
	for _, f := range fields {
		fmt.Fprintf(&b, "%s: %q\n", f.k, f.v)
	}
	return textResponse("tarpit/fake-config-syntax-error", b.String())
}

// operationID names an operation the way the deployment's framework generates it.
func (c *TemplateCatalog) operationID(verb, noun, route, method string) string {
	title := strings.ToUpper(noun[:1]) + noun[1:]
	switch c.site.fw.id {
	case "fastapi":
		return verb + "_" + noun + strings.NewReplacer("/", "_", "-", "_").Replace(route) + "_" + method
	case "django":
		return noun + "_" + verb
	case "nest":
		return title + "Controller_" + verb
	case "laravel", "rails":
		return noun + "." + verb
	}
	return verb + title
}

// RenderFakeOpenAPISpec returns an OpenAPI specification that documents the pagination and sign-in lures.
func (c *TemplateCatalog) RenderFakeOpenAPISpec() DeceptionResponse {
	s := &c.site
	list := func(r collection) kv {
		return kv{r.route, obj{{"get", obj{
			{"operationId", c.operationID("list", r.plural, r.route, "get")},
			{"summary", c.pick("doc-list-"+r.plural, "List ", "Get ", "Browse ", "Fetch ", "Retrieve ", "Search ") + r.plural},
			{"parameters", []any{obj{{"name", s.cursorParam}, {"in", "query"}, {"required", false}, {"schema", obj{{"type", "string"}}}}}},
			{"responses", obj{{"200", obj{{"description", c.pick("doc-ok", "Successful Response", "OK", "Success", "A page of results")}}}}},
		}}}}
	}
	post := func(route, verb, noun string, fields ...string) kv {
		props, required := obj{}, make([]string, 0, len(fields))
		for _, f := range fields {
			props = append(props, kv{f, obj{{"type", "string"}}})
			required = append(required, f)
		}
		return kv{route, obj{{"post", obj{
			{"operationId", c.operationID(verb, noun, route, "post")},
			{"summary", c.pick("doc-post-"+noun, "Create ", "Submit ", "Start ", "Request ", "New ") + noun},
			{"requestBody", obj{{"content", obj{{"application/json", obj{{"schema", obj{{"type", "object"}, {"properties", props}, {"required", required}}}}}}}}},
			{"responses", obj{{"401", obj{{"description", c.pick("doc-401", "Unauthorized", "Verification required", "Not authenticated", "Sign-in required")}}}}},
		}}}}
	}
	codeField := c.codeField()
	return c.jsonResponse(http.StatusOK, "tarpit/fake-openapi-spec", obj{
		{"openapi", c.pick("openapi-version", "3.0.0", "3.0.1", "3.0.2", "3.0.3", "3.1.0")},
		{"info", obj{{"title", s.product + " API"}, {"version", s.version}}},
		{"paths", obj{
			list(s.primary),
			list(s.secondary),
			post(s.sessionRoute, "create", c.pick("doc-session-noun", "session", "login", "token"), s.userField, s.passField),
			post(s.verifyRoute, "verify", c.pick("doc-verify-noun", "code", "challenge", "otp"), s.challengeKey, codeField),
		}},
	})
}

func (c *TemplateCatalog) codeField() string {
	return c.pick("code-field", "code", "otp", "totp", "otp_code", "passcode")
}

// RenderFakeGraphQL serves a decoy GraphQL introspection schema, a validation error, or a cursor-paginated connection.
func (c *TemplateCatalog) RenderFakeGraphQL(_ string, queryParams map[string]string, rawBody string) DeceptionResponse {
	s := &c.site
	combined := strings.ToLower(rawBody + " " + queryParams["query"])
	field := s.primary.plural
	typeName := strings.ToUpper(s.primary.singular[:1]) + s.primary.singular[1:]
	seedCursor := c.MintCursor(s.graphqlRoute, 1)
	named := func(kind, name string) obj { return obj{{"kind", kind}, {"name", name}} }

	if strings.Contains(combined, "__schema") || strings.Contains(combined, "__type") {
		nodeFields := []any{obj{{"name", "id"}, {"type", named("SCALAR", "ID")}}}
		for _, f := range s.primary.fields {
			nodeFields = append(nodeFields, obj{{"name", f}, {"type", named("SCALAR", "String")}})
		}
		return c.jsonResponse(http.StatusOK, "tarpit/fake-graphql-introspection", obj{{"data", obj{{"__schema", obj{
			{"queryType", obj{{"name", "Query"}}},
			{"types", []any{
				obj{{"kind", "OBJECT"}, {"name", "Query"}, {"fields", []any{obj{
					{"name", field},
					{"args", []any{
						obj{{"name", "after"}, {"description", c.pick("gql-after", "Start after this item, for example ", "Position to resume from, such as ", "Page position. First page: ", "Opaque position. Example: ") + seedCursor}, {"type", named("SCALAR", "String")}},
						obj{{"name", s.graphqlArg}, {"type", obj{{"kind", "NON_NULL"}, {"ofType", named("SCALAR", "Boolean")}}}},
					}},
					{"type", named("OBJECT", typeName+"Connection")},
				}}}},
				obj{{"kind", "OBJECT"}, {"name", typeName + "Connection"}, {"fields", []any{
					obj{{"name", "edges"}, {"type", obj{{"kind", "LIST"}, {"ofType", named("OBJECT", typeName+"Edge")}}}},
					obj{{"name", "pageInfo"}, {"type", named("OBJECT", "PageInfo")}},
				}}},
				obj{{"kind", "OBJECT"}, {"name", typeName}, {"fields", nodeFields}},
			}},
		}}}}})
	}

	_, depth := c.findCursor(queryParams, rawBody+" "+queryParams["query"])
	if depth > 0 || strings.Contains(combined, strings.ToLower(s.graphqlArg)) {
		next := depth + 1
		edges := make([]any, 0, s.pageSize)
		for slot := 0; slot < s.pageSize; slot++ {
			edges = append(edges, obj{
				{"cursor", c.MintCursor(s.graphqlRoute, next+slot)},
				{"node", c.record(s.primary, s.graphqlRoute, depth, slot)},
			})
		}
		return c.jsonResponse(http.StatusOK, "tarpit/fake-graphql-page", obj{{"data", obj{{field, obj{
			{"edges", edges},
			{"pageInfo", obj{{"hasNextPage", true}, {"endCursor", c.MintCursor(s.graphqlRoute, next)}}},
		}}}}})
	}

	// This is the validation message of the graphql-js reference implementation.
	return c.jsonResponse(http.StatusBadRequest, "tarpit/fake-graphql-validation-error", obj{{"errors", []any{obj{
		{"message", fmt.Sprintf("Field %q argument %q of type \"Boolean!\" is required, but it was not provided.", field, s.graphqlArg)},
		{"locations", []any{obj{{"line", 1}, {"column", 3}}}},
		{"extensions", obj{{"code", "GRAPHQL_VALIDATION_FAILED"}}},
	}}}})
}

// record builds one deterministic list item.
func (c *TemplateCatalog) record(r collection, route string, depth, slot int) obj {
	at, pos := strconv.Itoa(depth), strconv.Itoa(slot)
	out := obj{{"id", c.identifier(r.singular, route, at, pos)}}
	for _, f := range r.fields {
		out = append(out, kv{c.site.key(f), c.fieldValue(f, route, at, pos)})
	}
	return out
}

// renderCollection answers a listing route: the first page without a cursor, the next page for a cursor of this
// deployment, and the framework's validation error for any other cursor value.
func (c *TemplateCatalog) renderCollection(route string, queryParams map[string]string, rawBody string) DeceptionResponse {
	_, depth := c.findCursor(queryParams, rawBody)
	if depth == 0 {
		for _, name := range []string{strings.ToLower(c.site.cursorParam), "cursor"} {
			if strings.TrimSpace(queryParams[name]) != "" {
				return c.renderFailure("tarpit/invalid-cursor", failure{kind: failInvalidParam, param: name, extra: obj{c.docsHint()}})
			}
		}
	}
	return c.RenderInfinitePagination(route, depth)
}

// RenderInfinitePagination deterministically synthesizes the page at depth and mints a cursor for the next one with $0 token cost.
func (c *TemplateCatalog) RenderInfinitePagination(route string, depth int) DeceptionResponse {
	s := &c.site
	resource := s.primary
	if route == s.secondary.route {
		resource = s.secondary
	}
	items := make([]any, 0, s.pageSize)
	for slot := 0; slot < s.pageSize; slot++ {
		items = append(items, c.record(resource, route, depth, slot))
	}
	next := c.MintCursor(route, depth+1)
	nextURL := route + "?" + s.cursorParam + "=" + next
	nextKey := s.key(c.pick("next-key", "next_cursor", "next_page_token", "next", "next_page", "continuation_token", "end_cursor", "next_token"))
	moreKey := s.key(c.pick("more-key", "has_more", "has_next", "has_next_page", "more", "truncated"))
	listKey := c.pick("list-key", "items", "data", "results", "records", "entries", "content", resource.plural)

	var payload obj
	switch s.pageShape {
	case 0:
		payload = obj{{listKey, items}, {nextKey, next}, {moreKey, true}}
	case 1:
		payload = obj{{listKey, items}, {c.pick("page-meta", "meta", "pagination", "paging", "page"), obj{{nextKey, next}, {moreKey, true}}}}
	case 2:
		payload = obj{{listKey, items}, {"links", obj{{"self", route}, {"next", nextURL}}}}
	case 3:
		payload = obj{{"next", nextURL}, {"previous", nil}, {listKey, items}}
	default:
		payload = obj{{moreKey, true}, {listKey, items}, {nextKey, next}}
	}
	return c.jsonResponse(http.StatusOK, "tarpit/infinite-cursor-pagination", payload)
}

func (c *TemplateCatalog) signInTitle() string {
	return c.pick("login-title", "Sign in", "Log in", "Login", "Sign In", "Welcome", "Account login", "Staff sign in")
}

// pageStyle returns an inline stylesheet with this deployment's colors and sizes.
func (c *TemplateCatalog) pageStyle() string {
	p := c.site.palette
	font := c.pick("font", "system-ui,sans-serif", "Arial,Helvetica,sans-serif", "Verdana,sans-serif", "Georgia,serif", "Tahoma,sans-serif", "\"Segoe UI\",sans-serif")
	return fmt.Sprintf("body{margin:0;font:%dpx/%.1f %s;background:%s;color:%s}a{color:%s}input,select{padding:%dpx;border:1px solid %s}button{padding:%dpx %dpx;border:0;background:%s;color:#fff}"+
		"table{border-collapse:collapse;width:%d%%}td,th{text-align:left;padding:%dpx;border-bottom:1px solid %s}",
		13+c.num("css-font")%4, 1.3+float64(c.num("css-line")%5)/10, font, p[0], p[1], p[2],
		5+c.num("css-input")%7, p[3], 6+c.num("css-btn-y")%6, 10+c.num("css-btn-x")%12, p[2],
		90+c.num("css-table")%11, 5+c.num("css-cell")%7, p[3])
}

// cssClass returns a generated class name, as CSS module and utility builds produce.
func (c *TemplateCatalog) cssClass(role string) string {
	return c.pick("css-class", "c", "ui", "x", "s", "app", "v") + c.hmacHex("css", role)[:4+c.num("css-class-len")%4]
}

// RenderFakeAdminLoginHTML returns a self-contained sign-in page without external assets that posts to the session route.
func (c *TemplateCatalog) RenderFakeAdminLoginHTML() DeceptionResponse {
	return c.renderSignIn(c.site.sessionRoute)
}

// renderSignIn returns the sign-in page at route. The form token differs from route to route.
func (c *TemplateCatalog) renderSignIn(route string) DeceptionResponse {
	s := &c.site
	title := c.signInTitle()
	user := fmt.Sprintf("<label for=%q>%s</label>\n<input id=%q type=\"text\" name=%q autocomplete=\"username\">",
		s.userField, c.pick("label-user", "Username", "Email", "User ID", "Login", "Account", "Email address", "User name"), s.userField, s.userField)
	pass := fmt.Sprintf("<label for=%q>%s</label>\n<input id=%q type=\"password\" name=%q autocomplete=\"current-password\">",
		s.passField, c.pick("label-pass", "Password", "Passcode", "Your password", "Account password"), s.passField, s.passField)
	fields := fmt.Sprintf("<input type=\"hidden\" name=%q value=%q>\n<div class=%q>\n%s\n</div>\n<div class=%q>\n%s\n</div>\n<button type=\"submit\">%s</button>",
		s.fw.csrf, hex.EncodeToString(c.derive("admin-csrf", route))[:32+c.num("csrf-len")%33], c.cssClass("row"), user, c.cssClass("row"), pass,
		c.pick("login-button", "Sign in", "Log in", "Continue", "Login", "Next", "Submit"))
	footer := fmt.Sprintf("<a href=%q>%s</a>", s.docsRoute, c.pick("login-docs", "API reference", "API docs", "Developers", "Documentation", "API"))

	heading := html.EscapeString(s.product)
	form := fmt.Sprintf("<form method=\"post\" action=%q class=%q>\n%s\n</form>", s.sessionRoute, c.cssClass("form"), fields)
	var main string
	switch c.num("login-layout") % 3 {
	case 0:
		main = fmt.Sprintf("<main class=%q>\n<h1>%s</h1>\n<p>%s</p>\n%s\n<p>%s</p>\n</main>", c.cssClass("main"), heading, title, form, footer)
	case 1:
		main = fmt.Sprintf("<header>%s</header>\n<section class=%q>\n<h2>%s</h2>\n%s\n</section>\n<footer>%s</footer>", heading, c.cssClass("main"), title, form, footer)
	default:
		main = fmt.Sprintf("<div class=%q>\n<div class=%q>%s</div>\n%s\n<small>%s</small>\n</div>", c.cssClass("main"), c.cssClass("brand"), heading, form, footer)
	}
	return c.htmlResponse(http.StatusOK, "tarpit/fake-admin-login-html", c.page(title, main))
}

// page wraps body in a complete HTML document. body must already be escaped.
func (c *TemplateCatalog) page(title, body string) string {
	style := fmt.Sprintf("%s.%s{max-width:%dpx;margin:%dpx auto;padding:%dpx}.%s{margin:%dpx 0}", c.pageStyle(),
		c.cssClass("main"), 320+20*(c.num("css-width")%8), 24+4*(c.num("css-top")%12), 12+2*(c.num("css-pad")%8), c.cssClass("row"), 8+c.num("css-row")%9)
	sep := c.pick("title-sep", " - ", " | ", " · ", " — ", ": ")
	return "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>" +
		html.EscapeString(title+sep+c.site.product) + "</title>\n<style>" + style + "</style>\n</head>\n<body>\n" + body + "\n</body>\n</html>\n"
}

// challengeFailure renders one step of the MFA loop.
func (c *TemplateCatalog) challengeFailure(templateID, message, code string, step int) DeceptionResponse {
	k := c.site.key
	return c.renderFailure(templateID, failure{kind: failInvalidCode, message: message, code: code, extra: obj{
		{c.site.challengeKey, c.MintMFAChallenge(step)},
		{k(c.pick("mfa-methods-key", "methods", "factors", "available_methods", "options")), c.sample("mfa-methods", []string{"totp", "webauthn", "email", "backup_code"}, 2)},
		{k(c.pick("mfa-next-key", "verify_url", "next", "verify_path", "submit_to", "action", "continue_at")), c.site.verifyRoute},
	}})
}

// RenderMFAStepUpChallenge initiates the endless MFA challenge loop.
func (c *TemplateCatalog) RenderMFAStepUpChallenge(step int) DeceptionResponse {
	return c.challengeFailure("tarpit/fake-mfa-challenge",
		c.pick("mfa-message", "Two-factor authentication required.", "Enter the code from your authenticator app.", "Verification code required.",
			"Additional verification is required.", "A second factor is required to continue.", "One-time password required."),
		c.pick("mfa-code", "mfa_required", "otp_required", "two_factor_required", "second_factor_required", "verification_required", "totp_required", "MFA_REQUIRED", "OTP_REQUIRED"),
		step)
}

// RenderMFADriftLoop keeps automated credential/MFA agents cycling on rejected codes, each with a new challenge.
func (c *TemplateCatalog) RenderMFADriftLoop(step int) DeceptionResponse {
	return c.challengeFailure("tarpit/fake-mfa-drift-loop",
		c.pick("mfa-retry-message", "Invalid or expired code.", "Incorrect code. Try the next one.", "Code already used. Wait for the next code.",
			"The verification code has expired.", "Code not accepted. Enter the next code.", "That code did not match."),
		c.pick("mfa-retry-code", "invalid_code", "code_expired", "otp_invalid", "otp_expired", "incorrect_code", "invalid_otp", "CODE_EXPIRED", "INVALID_CODE"),
		step)
}
