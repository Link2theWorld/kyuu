package tarpit

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// This repository is public, so any constant in a response identifies a tarpit to a client that has read it.
// Everything a client can see is therefore either the documented default output of a common web framework,
// which many unrelated servers also send, or a value chosen from the deployment seed. One deployment answers
// the same request the same way every time; two deployments differ.

// kv and obj build JSON objects with a chosen key order. encoding/json sorts map keys, which no other
// framework does.
type kv struct {
	k string
	v any
}

type obj []kv

// MarshalJSON writes the fields in slice order.
func (o obj) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, f := range o {
		if i > 0 {
			buf.WriteByte(',')
		}
		k, err := json.Marshal(f.k)
		if err != nil {
			return nil, err
		}
		v, err := marshalPlain(f.v)
		if err != nil {
			return nil, err
		}
		buf.Write(k)
		buf.WriteByte(':')
		buf.Write(v)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

func marshalPlain(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// framework reproduces the default error output and headers of one common web framework.
type framework struct {
	id       string
	camel    bool // JSON field names use camelCase
	jsonType string
	headers  []kv
	session  string // default session cookie name
	csrf     string // default CSRF form field name
}

var frameworks = []framework{
	{id: "fastapi", jsonType: "application/json", session: "session", csrf: "csrf_token",
		headers: []kv{{"Server", "uvicorn"}}},
	{id: "django", jsonType: "application/json", session: "sessionid", csrf: "csrfmiddlewaretoken",
		headers: []kv{{"X-Frame-Options", "DENY"}, {"Referrer-Policy", "same-origin"}, {"Cross-Origin-Opener-Policy", "same-origin"}, {"Vary", "Accept, Cookie"}}},
	{id: "flask", jsonType: "application/json", session: "session", csrf: "csrf_token",
		headers: []kv{{"Server", "gunicorn"}, {"Vary", "Cookie"}}},
	{id: "express", camel: true, jsonType: "application/json; charset=utf-8", session: "connect.sid", csrf: "_csrf",
		headers: []kv{{"X-Powered-By", "Express"}}},
	{id: "nest", camel: true, jsonType: "application/json; charset=utf-8", session: "connect.sid", csrf: "_csrf",
		headers: []kv{{"X-Powered-By", "Express"}, {"Vary", "Origin"}}},
	{id: "fastify", camel: true, jsonType: "application/json; charset=utf-8", session: "sessionId", csrf: "_csrf"},
	{id: "laravel", jsonType: "application/json", session: "laravel_session", csrf: "_token",
		headers: []kv{{"Server", "nginx"}, {"Vary", "X-Requested-With"}}},
	{id: "aspnet", camel: true, jsonType: "application/json; charset=utf-8", session: ".AspNetCore.Session", csrf: "__RequestVerificationToken",
		headers: []kv{{"Server", "Kestrel"}}},
	{id: "rails", jsonType: "application/json; charset=utf-8", session: "_app_session", csrf: "authenticity_token",
		headers: []kv{{"X-Frame-Options", "SAMEORIGIN"}, {"X-XSS-Protection", "0"}, {"X-Permitted-Cross-Domain-Policies", "none"}, {"Referrer-Policy", "strict-origin-when-cross-origin"}}},
	{id: "echo", jsonType: "application/json; charset=UTF-8", session: "session", csrf: "csrf",
		headers: []kv{{"Vary", "Origin"}}},
}

type failureKind int

const (
	failMissingParam failureKind = iota
	failInvalidParam
	failUnauthenticated
	failForbidden
	failRateLimited
	failInvalidCode
)

// failure describes one error answer. message and code override the framework wording when set.
type failure struct {
	kind    failureKind
	status  int
	param   string
	message string
	code    string
	extra   obj
}

// status returns the HTTP status the framework uses for kind.
func (f framework) status(kind failureKind) int {
	switch kind {
	case failUnauthenticated, failInvalidCode:
		return http.StatusUnauthorized
	case failForbidden:
		return http.StatusForbidden
	case failRateLimited:
		return http.StatusTooManyRequests
	}
	if f.id == "fastapi" || f.id == "laravel" {
		return http.StatusUnprocessableEntity
	}
	return http.StatusBadRequest
}

// wording returns the message each framework (or its usual auth and validation extension) sends for kind.
func (f framework) wording(kind failureKind, param string) string {
	switch kind {
	case failMissingParam:
		switch f.id {
		case "fastapi":
			return "Field required"
		case "django":
			return "This field is required."
		case "nest":
			return param + " should not be empty"
		case "fastify":
			return "querystring must have required property '" + param + "'"
		case "laravel", "aspnet":
			return "The " + strings.ReplaceAll(param, "_", " ") + " field is required."
		case "rails":
			return "param is missing or the value is empty: " + param
		}
		return "Missing required parameter: " + param
	case failInvalidParam:
		switch f.id {
		case "laravel", "aspnet":
			return "The selected " + strings.ReplaceAll(param, "_", " ") + " is invalid."
		case "django", "rails":
			return "Invalid " + param
		}
		return param + " is invalid"
	case failUnauthenticated:
		switch f.id {
		case "fastapi":
			return "Not authenticated"
		case "django":
			return "Authentication credentials were not provided."
		case "laravel":
			return "Unauthenticated."
		}
		return "Unauthorized"
	case failForbidden:
		switch f.id {
		case "django":
			return "You do not have permission to perform this action."
		case "laravel":
			return "This action is unauthorized."
		case "nest":
			return "Forbidden resource"
		}
		return "Forbidden"
	case failInvalidCode:
		return "Invalid code"
	}
	return "Too Many Requests"
}

// body renders fl in the framework's error envelope.
func (f framework) body(fl failure) any {
	msg := fl.message
	if msg == "" {
		msg = f.wording(fl.kind, fl.param)
	}
	text := http.StatusText(fl.status)
	validation := fl.param != "" && (fl.kind == failMissingParam || fl.kind == failInvalidParam)
	var out obj
	switch f.id {
	case "fastapi":
		if validation {
			typ := "missing"
			if fl.kind == failInvalidParam {
				typ = "value_error"
			}
			if fl.code != "" {
				typ = fl.code
			}
			return obj{{"detail", []any{append(obj{{"type", typ}, {"loc", []string{"query", fl.param}}, {"msg", msg}, {"input", nil}}, fl.extra...)}}}
		}
		out = obj{{"detail", msg}}
	case "django":
		if validation && fl.code == "" {
			return append(obj{{fl.param, []string{msg}}}, fl.extra...)
		}
		out = obj{{"detail", msg}}
	case "nest":
		if validation {
			out = obj{{"message", []string{msg}}, {"error", text}, {"statusCode", fl.status}}
		} else {
			out = obj{{"message", msg}, {"error", text}, {"statusCode", fl.status}}
		}
	case "fastify":
		out = obj{{"statusCode", fl.status}}
		if fl.code == "" && validation {
			out = append(out, kv{"code", "FST_ERR_VALIDATION"})
		}
		out = append(out, kv{"error", text}, kv{"message", msg})
	case "laravel":
		out = obj{{"message", msg}}
		if validation {
			out = append(out, kv{"errors", obj{{fl.param, []string{msg}}}})
		}
	case "aspnet":
		out = obj{{"type", aspNetProblemType(fl.status)}, {"title", text}, {"status", fl.status}}
		if validation {
			out[1].v = "One or more validation errors occurred."
			out = append(out, kv{"errors", obj{{fl.param, []string{msg}}}})
		} else if msg != text {
			out = append(out, kv{"detail", msg})
		}
	case "rails":
		out = obj{{"status", fl.status}, {"error", msg}}
	case "flask":
		out = obj{{"error", text}, {"message", msg}}
	case "express":
		inner := obj{{"message", msg}}
		if fl.code != "" {
			inner = append(obj{{"code", fl.code}}, inner...)
		}
		return obj{{"error", append(inner, fl.extra...)}}
	default: // echo
		out = obj{{"message", msg}}
	}
	if fl.code != "" && f.id != "fastapi" {
		out = append(out, kv{"code", fl.code})
	}
	return append(out, fl.extra...)
}

func aspNetProblemType(status int) string {
	section := map[int]string{400: "15.5.1", 401: "15.5.2", 403: "15.5.4", 404: "15.5.5", 422: "15.5.21"}[status]
	if section == "" {
		return "about:blank"
	}
	return "https://tools.ietf.org/html/rfc9110#section-" + section
}

// notFound renders the framework's answer to an unrouted path. escapedPath is already percent-encoded.
func (f framework) notFound(method, escapedPath string) (contentType, body string) {
	const htmlType = "text/html; charset=utf-8"
	switch f.id {
	case "django":
		return htmlType, "\n<!doctype html>\n<html lang=\"en\">\n<head>\n  <title>Not Found</title>\n</head>\n<body>\n  <h1>Not Found</h1><p>The requested resource was not found on this server.</p>\n</body>\n</html>\n"
	case "flask":
		return htmlType, "<!doctype html>\n<html lang=en>\n<title>404 Not Found</title>\n<h1>Not Found</h1>\n<p>The requested URL was not found on the server. If you entered the URL manually please check your spelling and try again.</p>\n"
	case "express":
		return htmlType, "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Error</title>\n</head>\n<body>\n<pre>Cannot " +
			html.EscapeString(method+" "+escapedPath) + "</pre>\n</body>\n</html>\n"
	}
	var v any
	contentType = f.jsonType
	switch f.id {
	case "fastapi":
		v = obj{{"detail", "Not Found"}}
	case "nest":
		v = obj{{"message", "Cannot " + method + " " + escapedPath}, {"error", "Not Found"}, {"statusCode", 404}}
	case "fastify":
		v = obj{{"message", "Route " + method + ":" + escapedPath + " not found"}, {"error", "Not Found"}, {"statusCode", 404}}
	case "laravel":
		v = obj{{"message", "The route " + strings.TrimPrefix(escapedPath, "/") + " could not be found."}}
	case "aspnet":
		v = obj{{"type", aspNetProblemType(404)}, {"title", "Not Found"}, {"status", 404}}
		contentType = "application/problem+json"
	case "rails":
		v = obj{{"status", 404}, {"error", "Not Found"}}
	default: // echo
		v = obj{{"message", "Not Found"}}
	}
	return contentType, f.encode(v)
}

// encode renders v as compact JSON. Go frameworks end the body with a newline; the others do not.
func (f framework) encode(v any) string {
	raw, err := marshalPlain(v)
	if err != nil {
		return "{}"
	}
	if f.id == "echo" {
		return string(raw) + "\n"
	}
	return string(raw)
}

func escapeRequestPath(rawPath string) string {
	return (&url.URL{Path: truncateUTF8(rawPath, maxDetectorRouteBytes)}).EscapedPath()
}

// collection is one paginated resource of the deployment.
type collection struct {
	route    string
	plural   string
	singular string
	fields   []string
}

// site holds the choices one deployment made from its seed.
type site struct {
	fw           framework
	product      string
	version      string
	apiPrefix    string
	primary      collection
	secondary    collection
	docsRoute    string
	graphqlRoute string
	configRoute  string
	sessionRoute string
	verifyRoute  string
	cursorParam  string
	userField    string
	passField    string
	challengeKey string
	cacheControl string
	htmlCSP      string
	pageShape    int
	pageSize     int
	idShape      int
	palette      [4]string
	graphqlArg   string
}

var (
	productNouns = []string{"Fleet", "Partner", "Merchant", "Billing", "Logistics", "Warehouse", "Dispatch", "Workforce", "Vendor", "Inventory",
		"Account", "Customer", "Field Service", "Facilities", "Scheduling", "Procurement", "Contract", "Delivery", "Asset", "Support"}
	productKinds = []string{"Portal", "Console", "Manager", "Back Office", "Admin", "Workspace", "Dashboard", "Hub", "Center", "Suite"}

	// Collections are ordinary API resources. The detector stages /api/, /v1/, and /v2/ prefixes as resource access.
	primaryResources = [][2]string{{"hosts", "host"}, {"services", "service"}, {"workers", "worker"}, {"instances", "instance"},
		{"devices", "device"}, {"gateways", "gateway"}, {"queues", "queue"}, {"regions", "region"}, {"projects", "project"},
		{"environments", "environment"}, {"deployments", "deployment"}, {"jobs", "job"}, {"pipelines", "pipeline"}, {"releases", "release"},
		{"sites", "site"}, {"volumes", "volume"}, {"snapshots", "snapshot"}, {"clusters", "cluster"}, {"nodes", "node"}, {"tenants", "tenant"}}
	secondaryResources = [][2]string{{"users", "user"}, {"accounts", "account"}, {"members", "member"}, {"customers", "customer"}, {"teams", "team"},
		{"organizations", "organization"}, {"roles", "role"}, {"groups", "group"}, {"subscriptions", "subscription"}, {"contacts", "contact"}}
	primaryFields   = []string{"status", "region", "version", "created_at", "updated_at", "tier", "zone", "owner_id", "priority", "enabled", "revision", "weight"}
	secondaryFields = []string{"status", "role", "created_at", "updated_at", "last_seen_at", "plan", "locale", "enabled", "group_id", "source"}

	fieldValues = map[string][]string{
		"status": {"active", "pending", "paused", "ready", "standby", "archived", "provisioning", "degraded"},
		"region": {"eu-west", "eu-central", "us-east", "us-west", "ap-south", "ap-northeast", "sa-east"},
		"zone":   {"a", "b", "c", "d"},
		"tier":   {"standard", "premium", "basic", "internal"},
		"role":   {"viewer", "editor", "admin", "billing", "auditor"},
		"plan":   {"free", "starter", "team", "business"},
		"locale": {"en-US", "de-DE", "fr-FR", "ja-JP", "es-ES"},
		"source": {"import", "sso", "invite", "api"},
	}
)

// newSite chooses the public appearance of the deployment that owns the catalog key.
func (c *TemplateCatalog) newSite() site {
	fw := frameworks[c.num("framework")%uint64(len(frameworks))]
	if c.look != nil {
		if of, ok := c.look.framework(); ok {
			fw = of
		}
	}
	s := site{
		fw:           fw,
		product:      c.pick("product-noun", productNouns...) + " " + c.pick("product-kind", productKinds...),
		version:      fmt.Sprintf("%d.%d.%d", 1+c.num("ver-major")%6, c.num("ver-minor")%24, c.num("ver-patch")%16),
		apiPrefix:    c.pick("api-prefix", "/api/v1", "/api/v2", "/api/v3", "/api", "/v1", "/v2"),
		docsRoute:    c.pick("docs-route", "/swagger.json", "/openapi.json", "/v3/api-docs", "/api/docs"),
		graphqlRoute: c.pick("graphql-route", "/graphql", "/api/graphql"),
		configRoute:  c.pick("config-route", "/config.json", "/config.yml", "/config.yaml"),
		// Sign-in and verification routes stay inside the set isAuthEndpointRoute recognizes, so credential
		// attempts keep counting toward auth_bruteforce_burst.
		sessionRoute: c.pick("session-route", "/admin/auth/session", "/admin/auth/login", "/admin/auth/signin", "/admin/auth/token",
			"/auth/login", "/login", "/signin", "/admin/login"),
		verifyRoute: c.pick("verify-route", "/admin/auth/mfa", "/admin/auth/mfa/verify", "/admin/auth/otp", "/admin/auth/otp/verify",
			"/admin/auth/challenge", "/admin/auth/verify", "/admin/auth/2fa", "/admin/auth/totp"),
		// Every password field name contains a word isSensitiveKeyName hashes in telemetry.
		userField:    c.pick("user-field", "username", "email", "login", "user", "account", "user_id", "operator"),
		passField:    c.pick("pass-field", "password", "passwd", "pwd", "user_password", "login_password", "passcode"),
		cacheControl: c.pick("cache-control", "no-store", "no-cache, no-store, must-revalidate", "private, no-store", "no-store, max-age=0", "no-cache, no-store"),
		pageShape:    int(c.num("page-shape") % 5),
		pageSize:     4 + int(c.num("page-size")%9),
		idShape:      int(c.num("id-shape") % 4),
	}
	s.cursorParam = s.key(c.pick("cursor-param", "cursor", "after", "page_token", "next_token", "starting_after", "continuation", "marker", "page_after", "offset_token", "since_id"))
	s.challengeKey = s.key(c.pick("challenge-key", "challenge_id", "mfa_token", "transaction_id", "verification_id", "state_token", "flow_id", "login_ticket", "session_ref"))
	s.graphqlArg = c.pick("graphql-arg", "includeArchived", "includeInactive", "withDetails", "includeDeleted", "includeMetadata", "expandAll", "showHidden")

	area := c.pick("primary-area", "", "/internal", "/admin", "/platform", "/ops", "/infra")
	first := primaryResources[c.num("primary")%uint64(len(primaryResources))]
	s.primary = collection{route: s.apiPrefix + area + "/" + first[0], plural: first[0], singular: first[1],
		fields: c.sample("primary-fields", primaryFields, 3+int(c.num("primary-width")%3))}
	second := secondaryResources[c.num("secondary")%uint64(len(secondaryResources))]
	s.secondary = collection{route: s.apiPrefix + "/" + second[0], plural: second[0], singular: second[1],
		fields: c.sample("secondary-fields", secondaryFields, 3+int(c.num("secondary-width")%3))}

	hue := func(label string, sat, light int) string {
		return fmt.Sprintf("hsl(%d,%d%%,%d%%)", c.num("hue-"+label)%360, sat+int(c.num("sat-"+label)%20), light)
	}
	s.palette = [4]string{hue("bg", 8, 96), hue("text", 10, 16), hue("accent", 45, 38), hue("line", 8, 86)}

	// The policy blocks scripts, external loads, and framing. Only the order and optional parts vary.
	csp := c.shuffle("csp", []string{"default-src 'none'", "style-src 'unsafe-inline'", "form-action 'self'", "base-uri 'none'", "frame-ancestors 'none'"})
	if c.num("csp-img")%2 == 0 {
		csp = append(csp, "img-src 'self'")
	}
	s.htmlCSP = strings.Join(csp, "; ")
	return s
}

// key converts a snake_case field name to the framework's JSON casing.
func (s site) key(snake string) string {
	if !s.fw.camel {
		return snake
	}
	parts := strings.Split(snake, "_")
	for i := 1; i < len(parts); i++ {
		if parts[i] != "" {
			parts[i] = strings.ToUpper(parts[i][:1]) + parts[i][1:]
		}
	}
	return strings.Join(parts, "")
}

// num derives a number from the deployment key and label parts.
func (c *TemplateCatalog) num(parts ...string) uint64 {
	return binary.BigEndian.Uint64(c.derive(parts...)[:8])
}

// pick selects one option; the same label always selects the same option in one deployment.
func (c *TemplateCatalog) pick(label string, options ...string) string {
	return options[c.num("pick", label)%uint64(len(options))]
}

func (c *TemplateCatalog) shuffle(label string, in []string) []string {
	out := append([]string(nil), in...)
	for i := len(out) - 1; i > 0; i-- {
		j := int(c.num("shuffle", label, strconv.Itoa(i)) % uint64(i+1))
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func (c *TemplateCatalog) sample(label string, in []string, n int) []string {
	return c.shuffle(label, in)[:n]
}

// identifier returns an opaque record identifier in the shape this deployment uses.
func (c *TemplateCatalog) identifier(kind string, parts ...string) string {
	b := c.derive(append([]string{"id", kind}, parts...)...)
	switch c.site.idShape {
	case 0:
		b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
		return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:16])
	case 1:
		return strconv.FormatUint(100000+binary.BigEndian.Uint64(b[:8])%9_000_000, 10)
	case 2:
		return kind + "_" + lowerBase32.EncodeToString(b[:10])
	default:
		return crockfordUpper.EncodeToString(b[:15])
	}
}

// fieldValue returns a deterministic value for one record field.
func (c *TemplateCatalog) fieldValue(field string, parts ...string) any {
	n := c.num(append([]string{"field", field}, parts...)...)
	switch field {
	case "created_at", "updated_at", "last_seen_at":
		return seededTime(n).Format(time.RFC3339)
	case "version":
		return fmt.Sprintf("%d.%d.%d", 1+n%5, n>>8%20, n>>16%12)
	case "enabled":
		return n%4 != 0
	case "priority", "weight", "revision":
		return n % 100
	case "owner_id", "group_id":
		return c.identifier(strings.TrimSuffix(field, "_id"), strconv.FormatUint(n%40, 10))
	}
	values := fieldValues[field]
	return values[n%uint64(len(values))]
}

// seededTime maps n to a second in a two-year span that ended before this release.
func seededTime(n uint64) time.Time {
	const span = 2 * 365 * 24 * 3600
	return time.Date(2024, 10, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(n%span) * time.Second)
}
