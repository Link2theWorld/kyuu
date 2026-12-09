package traps

import (
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// MaxRecommendedTraps caps smart trap recommendations to 2-3 high-hit, non-disruptive placements (PRD 5.2).
const MaxRecommendedTraps = 3

// RecommendTraps deterministically selects 2-3 high-hit, non-disruptive canary placements
// from Module 1, 2, and 4 findings and read-only host/proxy facts (PRD Section 5.2 & 4.1).
func RecommendTraps(findings []core.Finding, facts []core.Fact) []core.TrapCandidate {
	activeFindings := make([]core.Finding, 0, len(findings))
	for _, f := range findings {
		if f.Status == "" || f.Status.IsActive() {
			activeFindings = append(activeFindings, f)
		}
	}

	idx := indexFacts(facts, activeFindings)
	var selected []core.TrapCandidate
	usedLocations := make(map[string]bool)

	addCandidate := func(c core.TrapCandidate) {
		if c.Host == "" && c.TargetID != "" {
			c.Host = c.TargetID
		}
		if c.TargetID == "" && c.Host != "" {
			c.TargetID = c.Host
		}
		key := c.PluginID + "|" + c.Host + "|" + c.Location
		if usedLocations[key] {
			return
		}
		usedLocations[key] = true
		c.RelatedFindings = dedupeSortedStrings(c.RelatedFindings)
		c.Priority = len(selected) + 1
		c.ID = core.ComputeFingerprint(c.PluginID, c.Host, c.Location)[:16]
		selected = append(selected, c)
	}

	// 1. Internal trap.fake_env on hosts with orphan SSH keys or privileged/edge account exposure.
	if cand, ok := selectFakeEnvCandidate(activeFindings, idx); ok {
		addCandidate(cand)
	}

	// 2. Internal trap.fake_ops_doc adjacent to Compose/app directories with plaintext secrets or privileged containers.
	if cand, ok := selectFakeOpsDocCandidate(activeFindings, idx); ok {
		addCandidate(cand)
	}

	// 3. External trap.proxy_route on hosts running public reverse proxies (Caddy / Nginx / Traefik).
	if cand, ok := selectProxyRouteCandidate(activeFindings, idx); ok {
		addCandidate(cand)
	}

	// Fallback placements if fewer than 2 primary categories matched on non-empty findings.
	if len(selected) < 2 && len(activeFindings) > 0 {
		for _, fb := range selectFallbackCandidates(activeFindings, idx) {
			if len(selected) >= MaxRecommendedTraps {
				break
			}
			addCandidate(fb)
		}
	}

	if len(selected) > MaxRecommendedTraps {
		selected = selected[:MaxRecommendedTraps]
	}
	return selected
}

type factIndex struct {
	userHomes     map[string]string   // "host|username" -> home path
	userGroups    map[string][]string // "host|username" -> groups
	publicSSH     map[string]bool     // host -> public SSH 22 detected
	publicProxies map[string][]string // host -> sorted unique public proxy kinds (caddy, nginx, traefik)
	explicitProxy map[string]bool     // host -> has explicit host.proxy_route with public=true
	hostFindings  map[string][]string // host -> active finding IDs
}

func indexFacts(facts []core.Fact, findings []core.Finding) factIndex {
	idx := factIndex{
		userHomes:     make(map[string]string),
		userGroups:    make(map[string][]string),
		publicSSH:     make(map[string]bool),
		publicProxies: make(map[string][]string),
		explicitProxy: make(map[string]bool),
		hostFindings:  make(map[string][]string),
	}

	proxySets := make(map[string]map[string]bool)
	recordProxy := func(host, kind string, explicit bool) {
		host = strings.TrimSpace(host)
		kind = normalizeProxyKind(kind)
		if host == "" || kind == "" {
			return
		}
		if proxySets[host] == nil {
			proxySets[host] = make(map[string]bool)
		}
		proxySets[host][kind] = true
		if explicit {
			idx.explicitProxy[host] = true
		}
	}

	for _, fact := range facts {
		host := strings.TrimSpace(fact.TargetID)
		if h := stringVal(fact.Data["host_id"]); h != "" && host == "" {
			host = h
		}
		switch fact.Kind {
		case "host.user":
			user := stringVal(fact.Data["username"])
			if user == "" {
				user = strings.TrimSpace(fact.Key)
			}
			if host != "" && user != "" {
				key := host + "|" + user
				if home := stringVal(fact.Data["home"]); home != "" {
					idx.userHomes[key] = home
				}
				if groups := stringSliceVal(fact.Data["groups"]); len(groups) > 0 {
					idx.userGroups[key] = groups
				}
			}
		case "host.socket":
			port := intVal(fact.Data["port"])
			bind := stringVal(fact.Data["bind_address"])
			tunnel := stringVal(fact.Data["tunnel"])
			isPublicBind := (bind == "0.0.0.0" || bind == "::" || bind == "*") && tunnel == ""
			if port == 22 && isPublicBind {
				idx.publicSSH[host] = true
			}
			if (port == 80 || port == 443) && isPublicBind {
				proc := strings.ToLower(stringVal(fact.Data["process"]))
				svc := strings.ToLower(stringVal(fact.Data["service"]))
				for _, candidate := range []string{proc, svc} {
					if pk := normalizeProxyKind(candidate); pk != "" {
						recordProxy(host, pk, false)
					}
				}
			}
		case "host.proxy_route":
			kind := stringVal(fact.Data["proxy_kind"])
			if kind == "" {
				kind = stringVal(fact.Data["kind"])
			}
			isPub, hasPub := boolVal(fact.Data["public"])
			listen := stringVal(fact.Data["listen"])
			if hasPub {
				if isPub {
					recordProxy(host, kind, true)
				}
			} else if !strings.HasPrefix(listen, "127.") && !strings.HasPrefix(listen, "localhost") && !strings.HasPrefix(listen, "100.64.") {
				recordProxy(host, kind, true)
			}
		}
	}

	for _, f := range findings {
		h := resolveFindingHost(f)
		if h == "" {
			continue
		}
		if f.ID != "" {
			idx.hostFindings[h] = append(idx.hostFindings[h], f.ID)
		}
		if f.RuleID == "zt02.public_ssh" || (strings.Contains(f.RuleID, "ssh") && f.Reachability.IsPublic()) {
			idx.publicSSH[h] = true
		}
	}

	for host, m := range proxySets {
		kinds := make([]string, 0, len(m))
		for k := range m {
			kinds = append(kinds, k)
		}
		sort.Strings(kinds)
		idx.publicProxies[host] = kinds
	}
	return idx
}

type scoredFakeEnv struct {
	score           int
	host            string
	username        string
	location        string
	reason          string
	relatedFindings []string
}

func selectFakeEnvCandidate(findings []core.Finding, idx factIndex) (core.TrapCandidate, bool) {
	var best *scoredFakeEnv

	// Index public SSH finding IDs by host so we can attach them as related context.
	pubSSHFindingByHost := make(map[string]string)
	for _, f := range findings {
		if f.RuleID == "zt02.public_ssh" {
			if h := resolveFindingHost(f); h != "" && f.ID != "" {
				pubSSHFindingByHost[h] = f.ID
			}
		}
	}

	for _, f := range findings {
		isOrphanKey := strings.HasPrefix(f.RuleID, "identity.orphan_ssh_key")
		isNopasswd := strings.HasPrefix(f.RuleID, "identity.nopasswd_sudo")
		isIdentity := f.Module == "module-2-identity" || strings.HasPrefix(f.RuleID, "identity.")
		if !isOrphanKey && !isNopasswd && !isIdentity {
			continue
		}

		host := resolveFindingHost(f)
		if host == "" {
			continue
		}
		username := extractUsername(f)
		homeDir := resolveUserHome(host, username, idx)
		loc := path.Join(homeDir, ".env.prod.bak")

		hasDocker := hasGroup(f, host, username, "docker", idx)
		hasSudo := hasGroup(f, host, username, "sudo", idx) || hasGroup(f, host, username, "wheel", idx) || isNopasswd
		sshPublic := idx.publicSSH[host] || f.Reachability.IsPublic() || boolFromMap(f.Evidence, "ssh_port_public")

		score := 10
		if isOrphanKey {
			score += 50
		}
		if f.RuleID == "identity.orphan_ssh_key_privileged" || hasDocker {
			score += 30
		} else if hasSudo {
			score += 15
		}
		if sshPublic {
			score += 20
		}

		var reason string
		switch {
		case isOrphanKey && hasDocker && sshPublic:
			reason = "Orphan SSH key with root-equivalent docker group membership on public SSH host."
		case isOrphanKey && hasDocker:
			reason = "Orphan SSH key with root-equivalent docker group membership on host."
		case isOrphanKey && sshPublic:
			reason = "Orphan SSH key on public SSH host."
		case isOrphanKey:
			reason = "Orphan SSH key on host account."
		case isNopasswd:
			reason = "Passwordless sudo account exposure on host."
		default:
			reason = "Legacy or privileged account exposure on host."
		}

		var related []string
		if f.ID != "" {
			related = append(related, f.ID)
		}
		if sshID := pubSSHFindingByHost[host]; sshID != "" && sshID != f.ID {
			related = append(related, sshID)
		}

		cand := &scoredFakeEnv{
			score:           score,
			host:            host,
			username:        username,
			location:        loc,
			reason:          reason,
			relatedFindings: related,
		}
		if best == nil || cand.score > best.score ||
			(cand.score == best.score && (cand.host < best.host || (cand.host == best.host && cand.location < best.location))) {
			best = cand
		}
	}

	if best == nil {
		return core.TrapCandidate{}, false
	}
	return core.TrapCandidate{
		PluginID:        PluginIDFakeEnv,
		Tier:            core.TrapTierInternal,
		TargetID:        best.host,
		Host:            best.host,
		Location:        best.location,
		Reason:          best.reason,
		RelatedFindings: best.relatedFindings,
	}, true
}

type dirBucket struct {
	host          string
	dir           string
	hasSecrets    bool
	hasPrivileged bool
	isCoolify     bool
	isCompose     bool
	findingIDs    []string
}

func selectFakeOpsDocCandidate(findings []core.Finding, _ factIndex) (core.TrapCandidate, bool) {
	buckets := make(map[string]*dirBucket)

	for _, f := range findings {
		isSecret := f.Module == "module-2-secrets" || strings.HasPrefix(f.RuleID, "secrets.")
		isPrivContainer := strings.HasPrefix(f.RuleID, "zt06.") || strings.Contains(f.RuleID, "container_privileged") || strings.Contains(f.RuleID, "docker_sock")
		if !isSecret && !isPrivContainer {
			continue
		}

		host := resolveFindingHost(f)
		filePath := extractFindingFilePath(f)
		if host == "" || filePath == "" {
			continue
		}
		dir := path.Dir(filePath)
		if dir == "." || dir == "" || dir == "/" {
			dir = "/srv/ops"
		}

		key := host + "|" + dir
		b := buckets[key]
		if b == nil {
			b = &dirBucket{host: host, dir: dir}
			buckets[key] = b
		}
		if isSecret {
			b.hasSecrets = true
		}
		if isPrivContainer {
			b.hasPrivileged = true
		}
		lowerPath := strings.ToLower(filePath)
		if strings.Contains(lowerPath, "coolify") {
			b.isCoolify = true
		}
		if strings.Contains(lowerPath, "compose") || strings.HasSuffix(lowerPath, ".yml") || strings.HasSuffix(lowerPath, ".yaml") {
			b.isCompose = true
		}
		if f.ID != "" {
			b.findingIDs = append(b.findingIDs, f.ID)
		}
	}

	var best *dirBucket
	bestScore := -1
	for _, b := range buckets {
		score := 0
		if b.hasSecrets {
			score += 40
		}
		if b.hasPrivileged {
			score += 40
		}
		if b.isCoolify {
			score += 15
		}
		if b.isCompose {
			score += 10
		}
		score += len(b.findingIDs)

		if score > bestScore || (score == bestScore && best != nil && (b.host < best.host || (b.host == best.host && b.dir < best.dir))) {
			best = b
			bestScore = score
		}
	}

	if best == nil {
		return core.TrapCandidate{}, false
	}

	var reason string
	switch {
	case best.isCoolify && best.hasSecrets && best.hasPrivileged:
		reason = "Adjacent to Coolify Compose directory with plaintext credentials and privileged containers."
	case best.hasSecrets && best.hasPrivileged:
		reason = "Adjacent to Compose directory with plaintext credentials and privileged containers."
	case best.isCoolify && best.hasSecrets:
		reason = "Adjacent to Coolify application directory with plaintext credentials."
	case best.hasSecrets:
		reason = "Adjacent to application directory with plaintext static credentials."
	default:
		reason = "Adjacent to Compose directory running privileged containers."
	}

	return core.TrapCandidate{
		PluginID:        PluginIDFakeOpsDoc,
		Tier:            core.TrapTierInternal,
		TargetID:        best.host,
		Host:            best.host,
		Location:        path.Join(best.dir, "OPS-DB-RECOVERY.md"),
		Reason:          reason,
		RelatedFindings: best.findingIDs,
	}, true
}

func selectProxyRouteCandidate(findings []core.Finding, idx factIndex) (core.TrapCandidate, bool) {
	if len(idx.publicProxies) == 0 {
		return core.TrapCandidate{}, false
	}

	var bestHost string
	bestScore := -1
	for host, kinds := range idx.publicProxies {
		score := len(kinds) * 10
		if idx.explicitProxy[host] {
			score += 50
		}
		score += len(idx.hostFindings[host]) * 2
		if score > bestScore || (score == bestScore && (bestHost == "" || host < bestHost)) {
			bestHost = host
			bestScore = score
		}
	}

	if bestHost == "" {
		return core.TrapCandidate{}, false
	}

	proxyLabel := strings.Join(idx.publicProxies[bestHost], "/")
	var related []string
	for _, f := range findings {
		if resolveFindingHost(f) == bestHost && f.ID != "" {
			related = append(related, f.ID)
		}
	}

	return core.TrapCandidate{
		PluginID:        PluginIDProxyRoute,
		Tier:            core.TrapTierExternal,
		TargetID:        bestHost,
		Host:            bestHost,
		Location:        strings.Join(DefaultProxyDecoyRoutes(), ", "),
		Reason:          fmt.Sprintf("Public reverse proxy (%s) decoy routes routed to daily recon digest only.", proxyLabel),
		RelatedFindings: related,
	}, true
}

func selectFallbackCandidates(findings []core.Finding, _ factIndex) []core.TrapCandidate {
	ranked := core.RankFindings(findings)
	var out []core.TrapCandidate
	seenHosts := make(map[string]bool)

	for _, f := range ranked {
		host := resolveFindingHost(f)
		if host == "" || seenHosts[host] {
			continue
		}
		seenHosts[host] = true

		var related []string
		if f.ID != "" {
			related = []string{f.ID}
		}
		if f.Reachability.IsPublic() {
			out = append(out, core.TrapCandidate{
				PluginID:        PluginIDFakeEnv,
				Tier:            core.TrapTierInternal,
				TargetID:        host,
				Host:            host,
				Location:        "/srv/app/.env.prod.bak",
				Reason:          "Publicly reachable service exposure on host.",
				RelatedFindings: related,
			})
		} else {
			out = append(out, core.TrapCandidate{
				PluginID:        PluginIDFakeOpsDoc,
				Tier:            core.TrapTierInternal,
				TargetID:        host,
				Host:            host,
				Location:        "/srv/app/OPS-DB-RECOVERY.md",
				Reason:          "Internal application recovery runbook placement near exposed asset.",
				RelatedFindings: related,
			})
		}
		if len(out) >= 2 {
			break
		}
	}
	return out
}

// DefaultProxyDecoyRoutes returns the canonical external reverse-proxy decoy paths (PRD 5.1 & Brief).
func DefaultProxyDecoyRoutes() []string {
	return []string{"/.env", "/admin-backup", "/.git/config"}
}

func resolveFindingHost(f core.Finding) string {
	if h := strings.TrimSpace(f.Asset.Host); h != "" {
		return h
	}
	if h := stringVal(f.Evidence["host"]); h != "" {
		return h
	}
	if idx := strings.IndexByte(f.Asset.ID, ':'); idx > 0 {
		return strings.TrimSpace(f.Asset.ID[:idx])
	}
	return ""
}

func extractUsername(f core.Finding) string {
	if u := stringVal(f.Evidence["username"]); u != "" {
		return u
	}
	// Pattern: "<host>:user:<username>"
	parts := strings.Split(f.Asset.ID, ":")
	for i := 0; i+1 < len(parts); i++ {
		if parts[i] == "user" && strings.TrimSpace(parts[i+1]) != "" {
			return strings.TrimSpace(parts[i+1])
		}
	}
	if f.Asset.Type == "user" && strings.TrimSpace(f.Asset.Name) != "" {
		return strings.TrimSpace(f.Asset.Name)
	}
	return ""
}

func resolveUserHome(host, username string, idx factIndex) string {
	if username != "" {
		if home, ok := idx.userHomes[host+"|"+username]; ok && home != "" {
			return home
		}
		if username == "root" {
			return "/root"
		}
		return path.Join("/home", username)
	}
	return "/opt/app"
}

func hasGroup(f core.Finding, host, username, targetGroup string, idx factIndex) bool {
	for _, g := range idx.userGroups[host+"|"+username] {
		if strings.EqualFold(g, targetGroup) {
			return true
		}
	}
	for _, key := range []string{"groups", "groups_include"} {
		for _, g := range stringSliceVal(f.Evidence[key]) {
			if strings.EqualFold(g, targetGroup) {
				return true
			}
		}
	}
	for _, hop := range f.AttackPath {
		if strings.Contains(strings.ToLower(hop), "group "+strings.ToLower(targetGroup)) {
			return true
		}
	}
	return false
}

func extractFindingFilePath(f core.Finding) string {
	for _, k := range []string{"path", "location", "compose_path", "file"} {
		if p := stripTrailingLineNumber(stringVal(f.Evidence[k])); strings.HasPrefix(p, "/") {
			return p
		}
	}
	if p := stripTrailingLineNumber(strings.TrimSpace(f.Asset.Location)); strings.HasPrefix(p, "/") {
		return p
	}
	// Pattern: "host-03:repo:/data/coolify/applications/acme-saas/compose.yml:26"
	if slashIdx := strings.IndexByte(f.Asset.ID, '/'); slashIdx >= 0 {
		return stripTrailingLineNumber(f.Asset.ID[slashIdx:])
	}
	return ""
}

func stripTrailingLineNumber(p string) string {
	p = strings.TrimSpace(p)
	if colonIdx := strings.LastIndexByte(p, ':'); colonIdx > 0 {
		suffix := p[colonIdx+1:]
		if _, err := strconv.Atoi(suffix); err == nil {
			return p[:colonIdx]
		}
	}
	return p
}

func normalizeProxyKind(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(lower, "caddy"):
		return "caddy"
	case strings.Contains(lower, "traefik"):
		return "traefik"
	case strings.Contains(lower, "nginx") || lower == "npm":
		return "nginx"
	default:
		return ""
	}
}

func stringVal(v any) string {
	switch tv := v.(type) {
	case string:
		return strings.TrimSpace(tv)
	default:
		return ""
	}
}

func stringSliceVal(v any) []string {
	switch tv := v.(type) {
	case []string:
		return tv
	case []any:
		out := make([]string, 0, len(tv))
		for _, item := range tv {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	default:
		return nil
	}
}

func intVal(v any) int {
	switch tv := v.(type) {
	case int:
		return tv
	case int64:
		return int(tv)
	case float64:
		return int(tv)
	case json.Number:
		n, _ := tv.Int64()
		return int(n)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(tv))
		return n
	default:
		return 0
	}
}

func boolVal(v any) (bool, bool) {
	switch tv := v.(type) {
	case bool:
		return tv, true
	case string:
		switch strings.ToLower(strings.TrimSpace(tv)) {
		case "true", "1", "yes":
			return true, true
		case "false", "0", "no":
			return false, true
		}
	}
	return false, false
}

func boolFromMap(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	b, ok := boolVal(m[key])
	return ok && b
}

func dedupeSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
