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

// MaxRecommendedTraps caps smart trap recommendations to 2-3 high-hit, non-disruptive placements.
const MaxRecommendedTraps = 3

// RecommendTraps deterministically selects 2-3 high-hit, non-disruptive canary placements
// from Module 1, 2, and 4 findings and read-only host/proxy facts.
//
// Every placement writes files on a host, so only findings on host targets count: targets with host.*
// facts collected from inside (SSH, local, fixture, and Windows collection). Cloud accounts, GitHub
// orgs, identity providers, clusters, DNS zones, AD domains, and hosts seen only from outside (L0) get
// none. Windows hosts (host.meta platform windows) get Windows paths and no proxy routes.
func RecommendTraps(findings []core.Finding, facts []core.Fact) []core.TrapCandidate {
	activeFindings := make([]core.Finding, 0, len(findings))
	for _, f := range findings {
		if f.Status == "" || f.Status.IsActive() {
			activeFindings = append(activeFindings, f)
		}
	}

	idx := indexFacts(facts, activeFindings)
	hostFindings := make([]core.Finding, 0, len(activeFindings))
	for _, f := range activeFindings {
		if idx.hosts[resolveFindingHost(f)] {
			hostFindings = append(hostFindings, f)
		}
	}
	activeFindings = hostFindings

	var selected []core.TrapCandidate
	usedLocations := make(map[string]bool)

	addCandidate := func(c core.TrapCandidate) {
		if c.Host == "" && c.TargetID != "" {
			c.Host = c.TargetID
		}
		if c.TargetID == "" && c.Host != "" {
			c.TargetID = c.Host
		}
		if !idx.hosts[c.TargetID] {
			return
		}
		if idx.windowsHosts[c.TargetID] {
			c.Platform = core.PlatformWindows
			if c.OwnerSID == "" {
				c.OwnerSID = idx.windowsOwnerSID(c.TargetID, c.Location)
			}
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
	userSIDs      map[string]string   // "host|username" -> Windows account SID
	hosts         map[string]bool     // targets with host.* facts collected from inside the host
	windowsHosts  map[string]bool     // hosts whose host.meta comes from the Windows collector
	publicSSH     map[string]bool     // host -> public SSH 22 detected
	publicProxies map[string][]string // host -> sorted unique public proxy kinds (caddy, nginx, traefik)
	explicitProxy map[string]bool     // host -> has explicit host.proxy_route with public=true
	hostFindings  map[string][]string // host -> active finding IDs
}

func indexFacts(facts []core.Fact, findings []core.Finding) factIndex {
	idx := factIndex{
		userHomes:     make(map[string]string),
		userGroups:    make(map[string][]string),
		userSIDs:      make(map[string]string),
		hosts:         make(map[string]bool),
		windowsHosts:  make(map[string]bool),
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
		inside := host != "" && strings.HasPrefix(fact.Kind, "host.") && !core.IsExternalVantage(fact)
		if inside {
			idx.hosts[host] = true
		}
		switch fact.Kind {
		case "host.meta":
			if inside && stringVal(fact.Data["platform"]) == core.PlatformWindows {
				idx.windowsHosts[host] = true
			}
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
				if sid := stringVal(fact.Data["sid"]); windowsSIDRe.MatchString(sid) {
					idx.userSIDs[key] = sid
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
	ownerSID        string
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
		var loc, ownerSID string
		if idx.windowsHosts[host] {
			loc = joinWindowsPath(resolveWindowsUserHome(host, username, idx), ".env.prod.bak")
			if validateWindowsTargetPath(loc) != nil {
				continue
			}
			ownerSID = idx.userSIDs[host+"|"+username]
		} else {
			loc = path.Join(resolveUserHome(host, username, idx), ".env.prod.bak")
		}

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
			ownerSID:        ownerSID,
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
		OwnerSID:        best.ownerSID,
	}, true
}

type dirBucket struct {
	host          string
	dir           string
	windows       bool
	hasSecrets    bool
	hasPrivileged bool
	hasAutostart  bool
	isCoolify     bool
	isCompose     bool
	findingIDs    []string
}

// windowsWritableAutostartRule is zerotrust.RuleZT06WindowsWritableAutorun: a service or scheduled task
// that starts code other users can change.
const windowsWritableAutostartRule = "zt06.windows_user_writable_autostart"

func selectFakeOpsDocCandidate(findings []core.Finding, idx factIndex) (core.TrapCandidate, bool) {
	buckets := make(map[string]*dirBucket)

	for _, f := range findings {
		host := resolveFindingHost(f)
		windows := idx.windowsHosts[host]
		isSecret := f.Module == "module-2-secrets" || strings.HasPrefix(f.RuleID, "secrets.")
		// ZT-06 on a Windows host covers autostart programs and Defender, not containers.
		var isPrivContainer, isAutostart bool
		if windows {
			isAutostart = f.RuleID == windowsWritableAutostartRule
		} else {
			isPrivContainer = strings.HasPrefix(f.RuleID, "zt06.") || strings.Contains(f.RuleID, "container_privileged") || strings.Contains(f.RuleID, "docker_sock")
		}
		if !isSecret && !isPrivContainer && !isAutostart {
			continue
		}

		var filePath, dir, key string
		if windows {
			filePath = extractWindowsFindingFilePath(f)
			if host == "" || filePath == "" {
				continue
			}
			dir = targetDir(core.PlatformWindows, filePath)
			if len(dir) <= len(`C:\`) {
				dir = windowsDefaultOpsDir
			}
			if validateWindowsTargetPath(joinWindowsPath(dir, "OPS-DB-RECOVERY.md")) != nil {
				continue
			}
			key = host + "|" + strings.ToLower(dir)
		} else {
			filePath = extractFindingFilePath(f)
			if host == "" || filePath == "" {
				continue
			}
			dir = path.Dir(filePath)
			if dir == "." || dir == "" || dir == "/" {
				dir = "/srv/ops"
			}
			key = host + "|" + dir
		}

		b := buckets[key]
		if b == nil {
			b = &dirBucket{host: host, dir: dir, windows: windows}
			buckets[key] = b
		}
		if isSecret {
			b.hasSecrets = true
		}
		if isPrivContainer {
			b.hasPrivileged = true
		}
		if isAutostart {
			b.hasAutostart = true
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
		if b.hasPrivileged || b.hasAutostart {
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
	case best.hasAutostart && best.hasSecrets:
		reason = "Adjacent to plaintext credentials and a user-writable program that Windows starts automatically."
	case best.hasAutostart:
		reason = "Adjacent to a user-writable program that Windows starts automatically."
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

	location := path.Join(best.dir, "OPS-DB-RECOVERY.md")
	if best.windows {
		location = joinWindowsPath(best.dir, "OPS-DB-RECOVERY.md")
	}
	return core.TrapCandidate{
		PluginID:        PluginIDFakeOpsDoc,
		Tier:            core.TrapTierInternal,
		TargetID:        best.host,
		Host:            best.host,
		Location:        location,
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
		// The route snippets are Caddy, nginx, and Traefik configs for Linux hosts.
		if !idx.hosts[host] || idx.windowsHosts[host] {
			continue
		}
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

func selectFallbackCandidates(findings []core.Finding, idx factIndex) []core.TrapCandidate {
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
		envPath, docPath := "/srv/app/.env.prod.bak", "/srv/app/OPS-DB-RECOVERY.md"
		if idx.windowsHosts[host] {
			envPath = joinWindowsPath(windowsDefaultAppDir, ".env.prod.bak")
			docPath = joinWindowsPath(windowsDefaultAppDir, "OPS-DB-RECOVERY.md")
		}
		if f.Reachability.IsPublic() {
			out = append(out, core.TrapCandidate{
				PluginID:        PluginIDFakeEnv,
				Tier:            core.TrapTierInternal,
				TargetID:        host,
				Host:            host,
				Location:        envPath,
				Reason:          "Publicly reachable service exposure on host.",
				RelatedFindings: related,
			})
		} else {
			out = append(out, core.TrapCandidate{
				PluginID:        PluginIDFakeOpsDoc,
				Tier:            core.TrapTierInternal,
				TargetID:        host,
				Host:            host,
				Location:        docPath,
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

// DefaultProxyDecoyRoutes returns the default external reverse-proxy decoy paths: process environment,
// .env variants, an LLM gateway config, a cloud credential file, and a backup index.
// Override with traps.proxy_routes or the "routes" spec param.
func DefaultProxyDecoyRoutes() []string {
	return []string{
		"/.env",
		"/.env.production",
		"/proc/self/environ",
		"/config.yaml",
		"/.aws/credentials",
		"/backup/",
	}
}

// AntiARTEXProxyDecoyRoutes returns high-signal credential-bridge, backup, and API schema bait routes
// frequently probed during low-and-slow autonomous AI agent reconnaissance.
func AntiARTEXProxyDecoyRoutes() []string {
	return []string{
		"/.git/HEAD",
		"/.env",
		"/id_rsa",
		"/backup.zip",
		"/openapi.json",
		"/api/v1/openapi.json",
		"/docs",
		"/redoc",
	}
}

// RecommendAntiARTEXDecoyCandidate constructs an external proxy_route TrapCandidate pre-populated
// with AntiARTEXProxyDecoyRoutes for a public reverse-proxy host.
func RecommendAntiARTEXDecoyCandidate(host, proxyLabel string, relatedFindings []string) core.TrapCandidate {
	cleanHost := strings.TrimSpace(host)
	cleanProxy := strings.TrimSpace(proxyLabel)
	if cleanProxy == "" {
		cleanProxy = "reverse-proxy"
	}
	loc := strings.Join(AntiARTEXProxyDecoyRoutes(), ", ")
	return core.TrapCandidate{
		ID:              core.ComputeFingerprint(PluginIDProxyRoute, cleanHost, loc)[:16],
		PluginID:        PluginIDProxyRoute,
		Tier:            core.TrapTierExternal,
		TargetID:        cleanHost,
		Host:            cleanHost,
		Location:        loc,
		Reason:          fmt.Sprintf("Public reverse proxy (%s) Anti-ARTEX credential-bridge and OpenAPI decoy routes routed to recon digest.", cleanProxy),
		RelatedFindings: dedupeSortedStrings(relatedFindings),
	}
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

// resolveWindowsUserHome returns the collected profile directory of a Windows account, C:\Users\<username>
// when none was collected, or C:\ProgramData\App without an account or for a DOMAIN\user name.
func resolveWindowsUserHome(host, username string, idx factIndex) string {
	if username == "" {
		return windowsDefaultAppDir
	}
	if home := windowsFilePath(idx.userHomes[host+"|"+username]); home != "" {
		return home
	}
	if strings.ContainsAny(username, `\/`) {
		return windowsDefaultAppDir
	}
	return joinWindowsPath(windowsUsersDir, username)
}

// windowsOwnerSID returns the SID of the Windows account whose profile directory holds location,
// preferring the longest profile path, or "" when no collected profile holds it.
func (idx factIndex) windowsOwnerSID(host, location string) string {
	lower := strings.ToLower(location)
	prefix := host + "|"
	keys := make([]string, 0, len(idx.userSIDs))
	for k := range idx.userSIDs {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	best, bestLen := "", 0
	for _, k := range keys {
		home := strings.ToLower(strings.TrimRight(windowsFilePath(idx.userHomes[k]), `\`))
		if len(home) <= len(`c:\`) || len(home) <= bestLen {
			continue
		}
		if strings.HasPrefix(lower, home+`\`) {
			best, bestLen = idx.userSIDs[k], len(home)
		}
	}
	return best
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

// extractWindowsFindingFilePath returns the Windows file path a finding on a Windows host names, with
// backslash separators, or "".
func extractWindowsFindingFilePath(f core.Finding) string {
	for _, k := range []string{"path", "location", "compose_path", "file"} {
		if p := windowsFilePath(stringVal(f.Evidence[k])); p != "" {
			return p
		}
	}
	if p := windowsFilePath(f.Asset.Location); p != "" {
		return p
	}
	// Pattern: "win-01:file:C:/Users/alice/.aws/credentials"
	id := f.Asset.ID
	for i := 0; i+2 < len(id); i++ {
		if (i == 0 || id[i-1] == ':') && isASCIILetter(id[i]) && id[i+1] == ':' && (id[i+2] == '\\' || id[i+2] == '/') {
			return windowsFilePath(id[i:])
		}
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
