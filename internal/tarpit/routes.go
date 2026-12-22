package tarpit

import "strings"

// routeExistsPercent is the share of plausible API route families a deployment answers with something other
// than 404. A server that answers every guessed resource name is as recognizable as one that answers every
// made-up path; a server that answers none gives an enumerating client nothing to follow.
const routeExistsPercent = 45

// apiRoots are the first path segments below which an API route is plausible.
var apiRoots = map[string]bool{
	"api": true, "v1": true, "v2": true, "v3": true, "v4": true, "internal": true, "admin": true, "auth": true, "oauth": true,
	"rest": true, "services": true, "mcp": true, "model": true, "key": true,
}

// apiWords are ordinary API path segments. A path with any other segment is treated as made up and gets the
// framework's 404: calibration probes such as /api/v1/zzz-nonexistent never match.
var apiWords = wordSet(`
	api v1 v2 v3 v4 internal admin auth oauth rest services private public platform ops infra system core
	users user accounts account members member customers customer teams team organizations organization orgs roles role
	groups group permissions permission sessions session profile me login signin signup register logout token tokens refresh
	keys key api-keys apikeys credentials secrets settings config configuration preferences features flags
	hosts host nodes node clusters cluster instances instance workers worker devices device gateways gateway queues queue
	regions region zones zone projects project environments environment deployments deployment jobs job tasks task pipelines
	pipeline releases release builds build sites site volumes volume snapshots snapshot backups backup images image tenants tenant
	orders order invoices invoice payments payment billing subscriptions subscription plans plan products product catalog cart
	checkout refunds coupons customers shipments returns inventory warehouse
	events event logs log audit metrics reports report exports export imports import files file uploads upload documents document
	messages message notifications notification webhooks webhook integrations integration connectors templates template
	tickets ticket comments comment tags tag search query status health info version stats summary list create update delete
	models model chat completions embeddings responses generate show ps embed tools functions mcp auths
	crm leads contacts contact campaigns analytics dashboards schedules schedule policies policy rules rule domains domain
	certificates certificate networks network topology registry repositories repository
`)

func wordSet(words string) map[string]bool {
	out := make(map[string]bool)
	for _, w := range strings.Fields(words) {
		out[w] = true
	}
	return out
}

// envVariants, commonLoginRoutes, and wellKnownRoutes are scanner targets that some deployments answer.
var (
	envVariants = map[string]bool{"/.env.local": true, "/.env.production": true, "/.env.prod": true, "/.env.staging": true,
		"/.env.bak": true, "/.env.backup": true, "/.env.example": true, "/.env.old": true, "/.env.dev": true}
	commonLoginRoutes = map[string]bool{"/login": true, "/signin": true, "/auth/login": true, "/wp-login.php": true}
)

// exists decides once per deployment whether an optional route family is present.
func (c *TemplateCatalog) exists(family string, percent uint64) bool {
	return c.num("exists", family)%100 < percent
}

// routeShape collapses record identifiers and drops empty segments. ok is false for a path that no
// ordinary API would route.
func routeShape(norm string) (shape, family string, ok bool) {
	kept := make([]string, 0, 8)
	root := ""
	for _, seg := range strings.Split(norm, "/") {
		if seg == "" {
			continue
		}
		if root == "" {
			root = seg
		}
		if len(kept) > 0 && looksLikeDynamicIDSegment(seg) {
			seg = ":id"
		} else if !apiWords[seg] {
			return "", "", false
		}
		kept = append(kept, seg)
		if len(kept) > 8 {
			return "", "", false
		}
	}
	if !apiRoots[root] || len(kept) < 2 {
		return "", "", false
	}
	// The family ends at the first resource name after the namespace segments.
	end := len(kept)
	for i, seg := range kept {
		if i > 0 && !namespaceWords[seg] {
			end = i + 1
			break
		}
	}
	return "/" + strings.Join(kept, "/"), "/" + strings.Join(kept[:end], "/"), true
}

var namespaceWords = wordSet("api v1 v2 v3 v4 internal admin private public platform ops infra system rest services")

// routeExists reports whether this deployment answers norm with something other than 404.
func (c *TemplateCatalog) routeExists(norm string) bool {
	_, family, ok := routeShape(norm)
	if !ok {
		return false
	}
	return c.exists(family, routeExistsPercent)
}

// isLoginRoute reports whether this deployment serves its sign-in form at norm.
func (c *TemplateCatalog) isLoginRoute(norm string) bool {
	switch norm {
	case "/admin", "/admin/login", c.site.sessionRoute:
		return true
	}
	return commonLoginRoutes[norm] && c.exists(norm, 50)
}
