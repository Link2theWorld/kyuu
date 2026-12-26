package egress

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

// DependencyCategory classifies legitimate outbound destinations for readable allowlist scripts.
type DependencyCategory string

const (
	CategoryBaselineDNSNTP    DependencyCategory = "baseline_dns_ntp"
	CategoryDistroMirror      DependencyCategory = "distro_package_mirror"
	CategoryContainerRegistry DependencyCategory = "container_registry"
	CategoryCloudflare        DependencyCategory = "cloudflare"
	CategorySaaSAPI           DependencyCategory = "saas_api"
	CategoryApprovedStorage   DependencyCategory = "approved_object_storage"
	CategoryConfiguredWebhook DependencyCategory = "configured_webhook"
)

// AllowedEndpoint represents a single deduplicated, human-readable outbound allowlist entry.
type AllowedEndpoint struct {
	Category DependencyCategory `json:"category"`
	Domain   string             `json:"domain,omitempty"`
	Target   string             `json:"target,omitempty"` // IPv4, IPv6, or CIDR
	Port     int                `json:"port"`
	Proto    string             `json:"proto"` // tcp or udp
	Note     string             `json:"note,omitempty"`
}

// AllowlistOptions configures minimal outbound allowlist script generation.
type AllowlistOptions struct {
	TargetID           string
	Records            []DestinationRecord
	Facts              []core.Fact
	RuleOpts           RuleOptions
	DNSResolvers       []string
	ConfiguredWebhooks []string
	ExtraAllowed       []AllowedEndpoint
	Ledger             *security.Ledger
	Actor              string
	OutputDir          string // optional local directory to write scripts for human review (never executed)
	Now                time.Time
}

// AllowlistBundle contains human-reviewable ufw and nftables outbound allowlist scripts and paired rollback scripts.
type AllowlistBundle struct {
	BundleID               string            `json:"bundle_id"`
	TargetID               string            `json:"target_id"`
	Entries                []AllowedEndpoint `json:"entries"`
	ExcludedAnomalousCount int               `json:"excluded_anomalous_count"`
	// NeverAllowed lists observed or configured destinations in a never-allow category. No allow rule is
	// generated for them; the scripts list them in a "Never allow" comment section.
	NeverAllowed           []NeverAllowedEndpoint `json:"never_allowed,omitempty"`
	UFWScript              string                 `json:"ufw_script"`
	UFWRollbackScript      string                 `json:"ufw_rollback_script"`
	NFTablesScript         string                 `json:"nftables_script"`
	NFTablesRollbackScript string                 `json:"nftables_rollback_script"`
	RollbackScript         string                 `json:"rollback_script"`
	CreatedAt              time.Time              `json:"created_at"`
}

// NeverAllowedEndpoint is a list domain of a never-allow category, such as oob_capture_service.
type NeverAllowedEndpoint struct {
	Category string `json:"category"`
	Service  string `json:"service"`
	Kind     string `json:"kind"`
	Domain   string `json:"domain"` // list domain, e.g. "oast.fun" or "*.trycloudflare.com"
}

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// CloudflareEdgePrefixes returns the published Cloudflare Anycast edge ranges.
func CloudflareEdgePrefixes() []netip.Prefix {
	return slices.Clone(core.CloudflareNetworks)
}

// IsCloudflareEdgeIP reports whether ipStr falls within published Cloudflare Anycast edge ranges.
func IsCloudflareEdgeIP(ipStr string) bool {
	addr, err := netip.ParseAddr(normalizeIP(ipStr))
	if err != nil {
		return false
	}
	return slices.ContainsFunc(core.CloudflareNetworks, func(p netip.Prefix) bool { return p.Contains(addr.Unmap()) })
}

// ClassifyLegitimateDependency deterministically classifies known package mirrors, container registries,
// Cloudflare endpoints, SaaS APIs, approved buckets, and configured webhooks.
func ClassifyLegitimateDependency(domain, ip string, port int, ruleOpts RuleOptions, webhookHosts map[string]bool) (DependencyCategory, bool) {
	dom := normalizeDomain(domain)
	norm := normalizeRuleOptions(ruleOpts)

	// Reject known malicious domains/IPs and non-standard C2/mining ports immediately.
	for _, sp := range norm.SuspiciousPorts {
		if port == sp {
			return "", false
		}
	}
	unauthRule := NewUnauthorizedExternalEndpointRule(norm)
	if unauthRule.isMaliciousIP(ip) {
		return "", false
	}
	if dom != "" && matchesDomainList(dom, norm.MaliciousDomains) {
		return "", false
	}

	if dom != "" && webhookHosts[dom] {
		return CategoryConfiguredWebhook, true
	}
	if ip != "" && webhookHosts[ip] {
		return CategoryConfiguredWebhook, true
	}

	if dom != "" {
		if bucket, _, isBucket := detectObjectStorageBucket(dom, nil); isBucket {
			if unauthRule.isApprovedBucket(bucket, dom) {
				return CategoryApprovedStorage, true
			}
			return "", false
		}

		distroDomains := []string{
			"debian.org", "ubuntu.com", "canonical.com", "alpinelinux.org",
			"rockylinux.org", "fedoraproject.org", "centos.org",
			"npmjs.org", "pypi.org", "pythonhosted.org", "golang.org", "crates.io",
		}
		if matchesDomainList(dom, distroDomains) && (port == 80 || port == 443) {
			return CategoryDistroMirror, true
		}

		registryDomains := []string{
			"docker.io", "docker.com", "ghcr.io", "githubusercontent.com",
			"quay.io", "gcr.io", "pkg.dev", "ecr.aws",
		}
		if matchesDomainList(dom, registryDomains) && port == 443 {
			return CategoryContainerRegistry, true
		}

		cfDomains := []string{
			"cloudflare.com", "cloudflareclient.com", "argotunnel.com", "one.one.one.one",
		}
		if matchesDomainList(dom, cfDomains) && (port == 443 || port == 7844 || port == 53) {
			return CategoryCloudflare, true
		}

		saasDomains := []string{
			"stripe.com", "twilio.com", "github.com", "githubassets.com",
			"linear.app", "slack.com", "discord.com", "discordapp.com",
			"telegram.org", "resend.com", "ntfy.sh", "letsencrypt.org",
		}
		if matchesDomainList(dom, saasDomains) && port == 443 {
			return CategorySaaSAPI, true
		}

		if isApprovedIPOrEndpoint(ip, dom, port, norm.ApprovedEndpoints) {
			return CategoryConfiguredWebhook, true
		}
	}

	if dom == "" && ip != "" && (port == 443 || port == 7844) && IsCloudflareEdgeIP(ip) {
		// Only classify bare Cloudflare edge IP as legitimate when explicitly approved;
		// otherwise bare public IP connections remain excluded unless backed by DNS.
		if isApprovedIPOrEndpoint(ip, "", port, norm.ApprovedEndpoints) {
			return CategoryCloudflare, true
		}
	}

	return "", false
}

// GenerateAllowlist builds readable `ufw` and `nftables` outbound allowlist scripts plus paired rollback scripts
// from observed legitimate dependencies and configured webhooks without executing any host changes,
// and records the generation event in `security.Ledger`.
func GenerateAllowlist(opts AllowlistOptions) (*AllowlistBundle, error) {
	targetID := strings.TrimSpace(opts.TargetID)
	if targetID == "" {
		targetID = "host"
	}
	now := opts.Now.UTC()
	if opts.Now.IsZero() {
		now = time.Now().UTC()
	}
	ruleOpts := normalizeRuleOptions(opts.RuleOpts)

	records := append([]DestinationRecord(nil), opts.Records...)
	if len(opts.Facts) > 0 {
		records = append(records, RecordsFromFacts(opts.Facts)...)
	}

	// Build domain -> observed resolved IPs map from records and DNS facts.
	domainIPs := make(map[string][]string)
	for _, r := range records {
		if r.Domain != "" && r.IP != "" && IsPublicRoutableIP(r.IP) {
			domainIPs[r.Domain] = appendUnique(domainIPs[r.Domain], r.IP)
		}
	}
	for _, f := range opts.Facts {
		if f.Kind == FactEgressDNS {
			dom := normalizeDomain(strVal(f.Data["domain"]))
			for _, ip := range strSlice(f.Data["resolved_ips"]) {
				if nip := normalizeIP(ip); dom != "" && nip != "" && IsPublicRoutableIP(nip) {
					domainIPs[dom] = appendUnique(domainIPs[dom], nip)
				}
			}
		}
	}

	webhookHosts, webhookEndpoints := parseConfiguredWebhooks(opts.ConfiguredWebhooks)

	// Out-of-band capture services are never allowed, including configured webhooks, unless exempted.
	oob, err := oobMatcherFor(ruleOpts)
	if err != nil {
		return nil, err
	}
	neverAllowed := make(map[string]NeverAllowedEndpoint)
	isNeverAllowed := func(host string) bool {
		if host == "" {
			return false
		}
		svc, ok := oob.Lookup(host)
		if !ok {
			return false
		}
		neverAllowed[svc.Matched] = NeverAllowedEndpoint{Category: OOBCategory, Service: svc.Name, Kind: svc.Kind, Domain: svc.Matched}
		return true
	}
	for host := range webhookHosts {
		if isNeverAllowed(host) {
			delete(webhookHosts, host)
		}
	}
	for _, f := range opts.Facts {
		if f.Kind == FactEgressDNS {
			isNeverAllowed(strVal(f.Data["domain"]))
		}
	}

	type entryKey struct {
		target string
		domain string
		port   int
		proto  string
	}
	seen := make(map[entryKey]bool)
	var entries []AllowedEndpoint

	addEntry := func(e AllowedEndpoint) {
		e.Domain = sanitizeShellCommentToken(normalizeDomain(e.Domain))
		e.Target = sanitizeTargetAddrOrCIDR(e.Target)
		e.Proto = strings.ToLower(strings.TrimSpace(e.Proto))
		if e.Proto != "udp" {
			e.Proto = "tcp"
		}
		if e.Port <= 0 || e.Port > 65535 {
			return
		}
		if e.Target == "" && e.Domain == "" {
			return
		}
		if isNeverAllowed(e.Domain) {
			return
		}
		// When an IP target is present, deduplicate by (target, port, proto) so scripts stay minimal.
		dedupDom := e.Domain
		if e.Target != "" {
			dedupDom = ""
		}
		k := entryKey{target: e.Target, domain: dedupDom, port: e.Port, proto: e.Proto}
		if seen[k] {
			return
		}
		seen[k] = true
		e.Note = sanitizeShellCommentToken(e.Note)
		entries = append(entries, e)
	}

	// 1. Baseline DNS & NTP
	resolvers := opts.DNSResolvers
	if len(resolvers) == 0 {
		resolvers = []string{"1.1.1.1", "1.0.0.1"}
	}
	for _, res := range resolvers {
		if nip := normalizeIP(res); nip != "" {
			addEntry(AllowedEndpoint{
				Category: CategoryBaselineDNSNTP,
				Target:   nip,
				Port:     53,
				Proto:    "udp",
				Note:     "DNS resolver",
			})
			addEntry(AllowedEndpoint{
				Category: CategoryBaselineDNSNTP,
				Target:   nip,
				Port:     53,
				Proto:    "tcp",
				Note:     "DNS resolver",
			})
		}
	}

	// 2. Observed legitimate dependencies from traffic/DNS window
	excludedCount := 0
	for _, rec := range records {
		if rec.Port == 53 || (rec.Proto == "udp" && rec.Port == 123) {
			continue
		}
		// Never bake bare public IP traffic without prior DNS into automatic allowlist unless explicitly configured.
		if rec.Domain == "" && !rec.HadPriorDNS && !webhookHosts[rec.IP] && !isApprovedIPOrEndpoint(rec.IP, "", rec.Port, ruleOpts.ApprovedEndpoints) {
			if rec.IsPublicIP {
				excludedCount++
			}
			continue
		}

		if isNeverAllowed(rec.Domain) {
			excludedCount++
			continue
		}
		cat, ok := ClassifyLegitimateDependency(rec.Domain, rec.IP, rec.Port, ruleOpts, webhookHosts)
		if !ok {
			excludedCount++
			continue
		}

		if rec.IP != "" && IsPublicRoutableIP(rec.IP) {
			addEntry(AllowedEndpoint{
				Category: cat,
				Domain:   rec.Domain,
				Target:   rec.IP,
				Port:     rec.Port,
				Proto:    rec.Proto,
				Note:     firstNonEmptyString(rec.Domain, string(cat)),
			})
		} else if rec.Domain != "" {
			if ips := domainIPs[rec.Domain]; len(ips) > 0 {
				for _, ip := range ips {
					addEntry(AllowedEndpoint{
						Category: cat,
						Domain:   rec.Domain,
						Target:   ip,
						Port:     rec.Port,
						Proto:    rec.Proto,
						Note:     rec.Domain,
					})
				}
			} else {
				addEntry(AllowedEndpoint{
					Category: cat,
					Domain:   rec.Domain,
					Port:     rec.Port,
					Proto:    rec.Proto,
					Note:     rec.Domain,
				})
			}
		}
	}

	// 3. Configured webhooks (with any observed DNS IPs expanded)
	for _, we := range webhookEndpoints {
		if we.Target != "" {
			addEntry(we)
			continue
		}
		if ips := domainIPs[we.Domain]; len(ips) > 0 {
			for _, ip := range ips {
				cp := we
				cp.Target = ip
				addEntry(cp)
			}
		} else {
			addEntry(we)
		}
	}

	// 4. Extra explicit operator endpoints
	for _, ex := range opts.ExtraAllowed {
		if ex.Category == "" {
			ex.Category = CategoryConfiguredWebhook
		}
		addEntry(ex)
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Category != entries[j].Category {
			return entries[i].Category < entries[j].Category
		}
		if entries[i].Domain != entries[j].Domain {
			return entries[i].Domain < entries[j].Domain
		}
		if entries[i].Target != entries[j].Target {
			return entries[i].Target < entries[j].Target
		}
		if entries[i].Port != entries[j].Port {
			return entries[i].Port < entries[j].Port
		}
		return entries[i].Proto < entries[j].Proto
	})

	seedParts := make([]string, 0, len(entries))
	for _, e := range entries {
		seedParts = append(seedParts, fmt.Sprintf("%s:%s:%s:%d/%s", e.Category, e.Domain, e.Target, e.Port, e.Proto))
	}
	bundleID := "egress_" + core.ComputeFingerprint("egress.allowlist", targetID, strings.Join(seedParts, ","))[:16]

	never := make([]NeverAllowedEndpoint, 0, len(neverAllowed))
	for _, n := range neverAllowed {
		never = append(never, n)
	}
	sort.Slice(never, func(i, j int) bool { return never[i].Domain < never[j].Domain })
	neverSection := renderNeverAllowSection(oob, never)

	ufwScript := renderUFWAllowlistScript(bundleID, targetID, entries, neverSection)
	ufwRollback := renderUFWRollbackScript(bundleID, targetID, entries)
	nftScript := renderNFTablesAllowlistScript(bundleID, targetID, entries, neverSection)
	nftRollback := renderNFTablesRollbackScript(bundleID, targetID)
	combinedRollback := renderCombinedRollbackScript(bundleID, targetID, entries)

	bundle := &AllowlistBundle{
		BundleID:               bundleID,
		TargetID:               targetID,
		Entries:                entries,
		ExcludedAnomalousCount: excludedCount,
		UFWScript:              ufwScript,
		UFWRollbackScript:      ufwRollback,
		NFTablesScript:         nftScript,
		NFTablesRollbackScript: nftRollback,
		RollbackScript:         combinedRollback,
		CreatedAt:              now,
	}
	if len(never) > 0 {
		bundle.NeverAllowed = never
	}

	if opts.Ledger != nil {
		actor := strings.TrimSpace(opts.Actor)
		if actor == "" {
			actor = "operator"
		}
		catsSet := make(map[string]bool)
		var cats []string
		for _, e := range entries {
			c := string(e.Category)
			if !catsSet[c] {
				catsSet[c] = true
				cats = append(cats, c)
			}
		}
		sort.Strings(cats)
		details := map[string]string{
			"bundle_id":      bundleID,
			"target_id":      targetID,
			"allowed_count":  strconv.Itoa(len(entries)),
			"excluded_count": strconv.Itoa(excludedCount),
			"categories":     strings.Join(cats, ","),
			"backends":       "ufw,nftables",
		}
		if len(never) > 0 {
			details["never_allowed_count"] = strconv.Itoa(len(never))
		}
		if _, err := opts.Ledger.Append("egress.allowlist.generate", actor, targetID, details); err != nil {
			return nil, fmt.Errorf("egress: append audit ledger: %w", err)
		}
	}

	if strings.TrimSpace(opts.OutputDir) != "" {
		if err := writeAllowlistBundleToDir(opts.OutputDir, bundle); err != nil {
			return nil, err
		}
	}

	return bundle, nil
}

func parseConfiguredWebhooks(rawList []string) (map[string]bool, []AllowedEndpoint) {
	hosts := make(map[string]bool)
	var endpoints []AllowedEndpoint

	for _, raw := range rawList {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		candidate := trimmed
		if !strings.Contains(candidate, "://") {
			candidate = "https://" + candidate
		}
		u, err := url.Parse(candidate)
		if err != nil || u.Hostname() == "" {
			continue
		}
		// Never keep path or query components from webhook URLs (which often carry secret tokens).
		h := strings.ToLower(strings.TrimSpace(u.Hostname()))
		port := 443
		if pStr := u.Port(); pStr != "" {
			if p, err := strconv.Atoi(pStr); err == nil && p > 0 && p <= 65535 {
				port = p
			}
		} else if strings.EqualFold(u.Scheme, "http") {
			port = 80
		}

		if nip := normalizeIP(h); nip != "" {
			hosts[nip] = true
			endpoints = append(endpoints, AllowedEndpoint{
				Category: CategoryConfiguredWebhook,
				Target:   nip,
				Port:     port,
				Proto:    "tcp",
				Note:     "configured webhook",
			})
		} else if dom := normalizeDomain(h); dom != "" {
			hosts[dom] = true
			endpoints = append(endpoints, AllowedEndpoint{
				Category: CategoryConfiguredWebhook,
				Domain:   dom,
				Port:     port,
				Proto:    "tcp",
				Note:     dom,
			})
		}
	}
	return hosts, endpoints
}

func renderUFWAllowlistScript(bundleID, targetID string, entries []AllowedEndpoint, neverSection string) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	fmt.Fprintf(&b, "# KYUU minimal outbound allowlist for ufw (%s · target: %s)\n", bundleID, sanitizeShellCommentToken(targetID))
	b.WriteString("# Review rules before running on target host. Paired rollback: ufw_rollback.sh\n")
	b.WriteString("set -eu\n\n")

	b.WriteString("BACKUP_DIR='/etc/ufw/kyuu-backup'\n")
	b.WriteString("mkdir -p \"$BACKUP_DIR\"\n")
	b.WriteString("if [ -f /etc/ufw/user.rules ]; then\n")
	b.WriteString("  cp -p /etc/ufw/user.rules \"$BACKUP_DIR/user.rules.bak\"\n")
	b.WriteString("fi\n")
	b.WriteString("if [ -f /etc/ufw/user6.rules ]; then\n")
	b.WriteString("  cp -p /etc/ufw/user6.rules \"$BACKUP_DIR/user6.rules.bak\"\n")
	b.WriteString("fi\n\n")

	b.WriteString(resolversOfHost)
	b.WriteString("allow_domain_out() {\n")
	b.WriteString("  dom=\"$1\"\n")
	b.WriteString("  port=\"$2\"\n")
	b.WriteString("  proto=\"$3\"\n")
	b.WriteString("  label=\"$4\"\n")
	b.WriteString("  if command -v getent >/dev/null 2>&1; then\n")
	b.WriteString("    for ip in $(getent ahosts \"$dom\" 2>/dev/null | awk '{print $1}' | sort -u); do\n")
	b.WriteString("      ufw allow out to \"$ip\" port \"$port\" proto \"$proto\" comment \"$label\"\n")
	b.WriteString("    done\n")
	b.WriteString("  fi\n")
	b.WriteString("}\n\n")

	b.WriteString("# Baseline loopback, DHCP and NTP\n")
	b.WriteString("ufw allow out on lo\n")
	b.WriteString("ufw allow out 67/udp comment 'kyuu: dhcp'\n")
	b.WriteString("ufw allow out 547/udp comment 'kyuu: dhcp'\n")
	b.WriteString("ufw allow out 123/udp comment 'kyuu: ntp'\n")
	b.WriteString("for ip in $(resolvers); do\n")
	b.WriteString("  ufw allow out to \"$ip\" port 53 comment 'kyuu: dns'\n")
	b.WriteString("  ufw allow out to \"$ip\" port 853 proto tcp comment 'kyuu: dns'\n")
	b.WriteString("done\n\n")

	var lastCat DependencyCategory
	for _, e := range entries {
		if e.Category != lastCat {
			fmt.Fprintf(&b, "# Category: %s\n", e.Category)
			lastCat = e.Category
		}
		comment := fmt.Sprintf("kyuu:%s", e.Category)
		if e.Domain != "" {
			comment = fmt.Sprintf("kyuu:%s %s", e.Category, e.Domain)
		}
		if len(comment) > 64 {
			comment = comment[:64]
		}
		if e.Target != "" {
			fmt.Fprintf(&b, "ufw allow out to %s port %d proto %s comment %s\n",
				shellSingleQuote(e.Target), e.Port, e.Proto, shellSingleQuote(comment))
		} else if e.Domain != "" {
			fmt.Fprintf(&b, "allow_domain_out %s %d %s %s\n",
				shellSingleQuote(e.Domain), e.Port, shellSingleQuote(e.Proto), shellSingleQuote(comment))
		}
	}

	if neverSection != "" {
		b.WriteString("\n")
		b.WriteString(neverSection)
	}

	b.WriteString("\n# Enforce default deny for unlisted outbound destinations\n")
	b.WriteString(undoLater("ufw default allow outgoing && ufw reload"))
	b.WriteString("ufw default deny outgoing\n")
	b.WriteString("ufw reload\n")
	return b.String()
}

func renderUFWRollbackScript(bundleID, targetID string, entries []AllowedEndpoint) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	fmt.Fprintf(&b, "# KYUU outbound allowlist rollback for ufw (%s · target: %s)\n", bundleID, sanitizeShellCommentToken(targetID))
	b.WriteString("set -eu\n\n")
	b.WriteString(stopUndo)

	b.WriteString("BACKUP_DIR='/etc/ufw/kyuu-backup'\n")
	b.WriteString("ufw default allow outgoing\n")
	b.WriteString("if [ -f \"$BACKUP_DIR/user.rules.bak\" ]; then\n")
	b.WriteString("  cp -p \"$BACKUP_DIR/user.rules.bak\" /etc/ufw/user.rules\n")
	b.WriteString("fi\n")
	b.WriteString("if [ -f \"$BACKUP_DIR/user6.rules.bak\" ]; then\n")
	b.WriteString("  cp -p \"$BACKUP_DIR/user6.rules.bak\" /etc/ufw/user6.rules\n")
	b.WriteString("fi\n")

	for _, e := range entries {
		if e.Target != "" {
			fmt.Fprintf(&b, "ufw delete allow out to %s port %d proto %s >/dev/null 2>&1 || true\n",
				shellSingleQuote(e.Target), e.Port, e.Proto)
		}
	}
	b.WriteString("ufw delete allow out 123/udp >/dev/null 2>&1 || true\n")
	b.WriteString("ufw reload\n")
	return b.String()
}

// resolversOfHost is a shell function that prints the addresses of the name servers that the host asks.
const resolversOfHost = `resolvers() {
  cat /etc/resolv.conf /run/systemd/resolve/resolv.conf 2>/dev/null |
    awk '$1 == "nameserver" { sub(/%.*/, "", $2); if ($2 ~ /^[0-9a-fA-F.:]+$/) print $2 }' | sort -u
}

`

// undoLater returns shell commands that have systemd run undo in 10 minutes, unless a person stops that.
func undoLater(undo string) string {
	return `if [ -d /run/systemd/system ]; then
  systemctl stop kyuu-egress-undo.timer 2>/dev/null || true
  systemctl reset-failed kyuu-egress-undo.service 2>/dev/null || true
  systemd-run -q --unit=kyuu-egress-undo --on-active=10min /bin/sh -c ` + shellSingleQuote(undo) + `
  echo "This ends in 10 minutes. When all works, keep it: systemctl stop kyuu-egress-undo.timer"
fi

`
}

const stopUndo = "systemctl stop kyuu-egress-undo.timer 2>/dev/null || true\n\n"

func renderNFTablesAllowlistScript(bundleID, targetID string, entries []AllowedEndpoint, neverSection string) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	fmt.Fprintf(&b, "# KYUU minimal outbound allowlist for nftables (%s · target: %s)\n", bundleID, sanitizeShellCommentToken(targetID))
	b.WriteString("# Review ruleset before running on target host. Paired rollback: nftables_rollback.sh\n")
	b.WriteString("set -eu\n\n")

	b.WriteString("BACKUP_FILE='/etc/nftables.kyuu.bak'\n")
	b.WriteString("nft list ruleset > \"$BACKUP_FILE\"\n\n")

	b.WriteString(resolversOfHost)
	b.WriteString("# Names are looked up before anything is refused.\n")
	b.WriteString("allow() { # address, protocol, port\n")
	b.WriteString("  case \"$1\" in *:*) echo \"    ip6 daddr $1 $2 dport $3 accept\" ;; *) echo \"    ip daddr $1 $2 dport $3 accept\" ;; esac\n")
	b.WriteString("}\n")
	b.WriteString("found=$(\n")
	b.WriteString("  for ip in $(resolvers); do allow \"$ip\" udp 53; allow \"$ip\" tcp 53; allow \"$ip\" tcp 853; done\n")
	for _, e := range entries {
		if e.Target == "" && e.Domain != "" {
			fmt.Fprintf(&b, "  for ip in $(getent ahosts %s 2>/dev/null | awk '{print $1}' | sort -u); do allow \"$ip\" %s %d; done\n", shellSingleQuote(e.Domain), e.Proto, e.Port)
		}
	}
	b.WriteString(")\n\n")

	b.WriteString(undoLater("nft delete table inet kyuu_egress"))
	b.WriteString("{ cat <<'KYUU_NFT_EOF'\n")
	b.WriteString("table inet kyuu_egress\n")
	b.WriteString("delete table inet kyuu_egress\n")
	b.WriteString("table inet kyuu_egress {\n")
	b.WriteString("  chain output {\n")
	b.WriteString("    type filter hook output priority 0; policy drop;\n")
	b.WriteString("    oif \"lo\" accept\n")
	b.WriteString("    ct state established,related accept\n")
	b.WriteString("    ip protocol icmp accept\n")
	b.WriteString("    ip6 nexthdr icmpv6 accept\n")
	b.WriteString("    udp dport { 67, 123, 547 } accept\n") // DHCP and NTP

	var lastCat DependencyCategory
	for _, e := range entries {
		if e.Target == "" {
			continue
		}
		if e.Category != lastCat {
			fmt.Fprintf(&b, "    # Category: %s\n", e.Category)
			lastCat = e.Category
		}
		family := "ip"
		if strings.Contains(e.Target, ":") {
			family = "ip6"
		}
		comment := string(e.Category)
		if e.Domain != "" {
			comment = string(e.Category) + ":" + e.Domain
		}
		if len(comment) > 64 {
			comment = comment[:64]
		}
		fmt.Fprintf(&b, "    %s daddr %s %s dport %d accept comment \"%s\"\n",
			family, e.Target, e.Proto, e.Port, comment)
	}

	b.WriteString("KYUU_NFT_EOF\n")
	b.WriteString("printf '%s\\n  }\\n}\\n' \"$found\"; } | nft -f -\n")

	if neverSection != "" {
		b.WriteString("\n")
		b.WriteString(neverSection)
	}

	return b.String()
}

func renderNFTablesRollbackScript(bundleID, targetID string) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	fmt.Fprintf(&b, "# KYUU outbound allowlist rollback for nftables (%s · target: %s)\n", bundleID, sanitizeShellCommentToken(targetID))
	b.WriteString("set -eu\n\n")
	b.WriteString(stopUndo)

	b.WriteString("if command -v nft >/dev/null 2>&1; then\n")
	b.WriteString("  if nft list table inet kyuu_egress >/dev/null 2>&1; then\n")
	b.WriteString("    nft delete table inet kyuu_egress\n")
	b.WriteString("  fi\n")
	b.WriteString("fi\n")
	return b.String()
}

func renderCombinedRollbackScript(bundleID, targetID string, entries []AllowedEndpoint) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	fmt.Fprintf(&b, "# KYUU paired outbound allowlist rollback script (%s · target: %s)\n", bundleID, sanitizeShellCommentToken(targetID))
	b.WriteString("set -eu\n\n")
	b.WriteString(stopUndo)

	b.WriteString("if command -v nft >/dev/null 2>&1; then\n")
	b.WriteString("  if nft list table inet kyuu_egress >/dev/null 2>&1; then\n")
	b.WriteString("    nft delete table inet kyuu_egress\n")
	b.WriteString("  fi\n")
	b.WriteString("fi\n\n")

	b.WriteString("if command -v ufw >/dev/null 2>&1; then\n")
	b.WriteString("  ufw default allow outgoing >/dev/null 2>&1 || true\n")
	b.WriteString("  if [ -f /etc/ufw/kyuu-backup/user.rules.bak ]; then\n")
	b.WriteString("    cp -p /etc/ufw/kyuu-backup/user.rules.bak /etc/ufw/user.rules\n")
	b.WriteString("  fi\n")
	b.WriteString("  if [ -f /etc/ufw/kyuu-backup/user6.rules.bak ]; then\n")
	b.WriteString("    cp -p /etc/ufw/kyuu-backup/user6.rules.bak /etc/ufw/user6.rules\n")
	b.WriteString("  fi\n")
	for _, e := range entries {
		if e.Target != "" {
			fmt.Fprintf(&b, "  ufw delete allow out to %s port %d proto %s >/dev/null 2>&1 || true\n",
				shellSingleQuote(e.Target), e.Port, e.Proto)
		}
	}
	b.WriteString("  ufw reload >/dev/null 2>&1 || true\n")
	b.WriteString("fi\n")
	return b.String()
}

// renderNeverAllowSection lists the oob_capture_service category as shell comments. Quick tunnels and
// request bins share anycast and hosting IPs with unrelated sites, so no IP deny rule is generated:
// the default deny policy blocks them.
func renderNeverAllowSection(oob *OOBMatcher, observed []NeverAllowedEndpoint) string {
	if oob == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Never allow: %s (list %s)\n", OOBCategory, sanitizeShellCommentToken(oob.Version()))
	b.WriteString("# Request bins, OAST domains, quick tunnels and DNS logs. No allow rule is generated for them;\n")
	b.WriteString("# the default deny policy blocks them.\n")
	if len(observed) > 0 {
		parts := make([]string, 0, len(observed))
		for _, n := range observed {
			parts = append(parts, fmt.Sprintf("%s (%s)", oobCommentPattern(n.Domain), sanitizeShellCommentToken(n.Service)))
		}
		writeWrappedComment(&b, "# Observed: ", ", ", parts)
	}
	var domains []string
	for _, svc := range oob.Services() {
		for _, d := range svc.Domains {
			domains = append(domains, oobCommentPattern(d))
		}
	}
	writeWrappedComment(&b, "# Domains: ", " ", domains)
	return b.String()
}

// oobCommentPattern keeps a validated list pattern ("*.example.com") safe for a shell comment.
func oobCommentPattern(p string) string {
	if strings.HasPrefix(p, "*.") {
		return "*." + sanitizeShellCommentToken(p[2:])
	}
	return sanitizeShellCommentToken(p)
}

func writeWrappedComment(b *strings.Builder, prefix, sep string, items []string) {
	line := prefix
	for i, item := range items {
		if i > 0 && len(line)+len(sep)+len(item) > 100 {
			b.WriteString(strings.TrimRight(line+sep, " ") + "\n")
			line = "#   " + item
			continue
		}
		if i > 0 {
			line += sep
		}
		line += item
	}
	b.WriteString(line + "\n")
}

func writeAllowlistBundleToDir(outDir string, bundle *AllowlistBundle) error {
	if strings.TrimSpace(outDir) == "" {
		return errors.New("egress: empty output directory")
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return fmt.Errorf("egress: mkdir allowlist dir: %w", err)
	}
	files := map[string]string{
		"ufw_allowlist.sh":      bundle.UFWScript,
		"ufw_rollback.sh":       bundle.UFWRollbackScript,
		"nftables_allowlist.sh": bundle.NFTablesScript,
		"nftables_rollback.sh":  bundle.NFTablesRollbackScript,
		"rollback.sh":           bundle.RollbackScript,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(outDir, name), []byte(content), 0o700); err != nil {
			return err
		}
	}
	return nil
}

func sanitizeTargetAddrOrCIDR(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "/") {
		if pfx, err := netip.ParsePrefix(s); err == nil {
			return pfx.String()
		}
		return ""
	}
	if ip := net.ParseIP(s); ip != nil {
		if addr, err := netip.ParseAddr(s); err == nil {
			return addr.Unmap().String()
		}
	}
	return ""
}

func sanitizeShellCommentToken(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' || r == ':' || r == ' ' {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
