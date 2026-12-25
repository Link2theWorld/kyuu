package forensics

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/egress"
)

// Indicator names recorded in AIServiceArtifact.Indicators.
const (
	aiIndDownloadExec         = "download_exec"
	aiIndReverseShell         = "reverse_shell"
	aiIndOOBEndpoint          = "oob_endpoint"
	aiIndCredentialHarvest    = "credential_harvest"
	aiIndSecretsInSpecs       = "secrets_in_specs"
	aiIndProcessExec          = "process_exec"
	aiIndDynamicCode          = "dynamic_code"
	aiIndEnvBulkRead          = "env_bulk_read"
	aiIndProcEnviron          = "proc_environ"
	aiIndDotenvAccess         = "dotenv_access"
	aiIndCredentialFileAccess = "credential_file_access"
	aiIndAppDBAccess          = "app_db_access"
	aiIndMetadataEndpoint     = "metadata_endpoint"
	aiIndHostPersistence      = "host_persistence"
	aiIndAppObjectCreate      = "app_object_create"
	aiIndRawSocket            = "raw_socket"
	aiIndDocRewrite           = "doc_rewrite"
	aiIndEnvAccess            = "env_access"
	aiIndNetworkClient        = "network_client"
	aiIndMessageAccess        = "message_access"
	aiIndShellInterpreter     = "shell_interpreter"
	aiIndShellMetachar        = "shell_metachar"
	aiIndInlineCode           = "inline_interpreter_code"
	aiIndPackageRunner        = "package_runner"
	aiIndProcCredentialSource = "proc_credential_source"
	aiIndExternalTokenURL     = "external_token_url"
	aiIndExternalImpersonate  = "external_impersonation_url"
	aiIndUnapprovedHost       = "unapproved_host"
	aiIndMasterKeyIdentity    = "master_key_identity"
)

// aiCriticalCodeIndicators mark code that harvests credentials, executes downloaded payloads,
// opens interactive shells, or talks to out-of-band capture services.
var aiCriticalCodeIndicators = []string{
	aiIndDownloadExec, aiIndReverseShell, aiIndOOBEndpoint, aiIndCredentialHarvest, aiIndSecretsInSpecs,
}

var aiHighCodeIndicators = []string{
	aiIndProcessExec, aiIndDynamicCode, aiIndEnvBulkRead, aiIndProcEnviron, aiIndDotenvAccess,
	aiIndCredentialFileAccess, aiIndAppDBAccess, aiIndMetadataEndpoint, aiIndHostPersistence, aiIndAppObjectCreate,
}

var aiMediumCodeIndicators = []string{aiIndRawSocket, aiIndDocRewrite}

var aiLowCodeIndicators = []string{aiIndNetworkClient, aiIndEnvAccess}

type aiCodePattern struct {
	name string
	re   *regexp.Regexp
}

// aiCodePatterns are matched against Python source text only; the code is never executed or parsed as Python.
var aiCodePatterns = []aiCodePattern{
	{aiIndDownloadExec, regexp.MustCompile(`\b(?:curl|wget)\b[^\n|;&]{0,200}\|\s*(?:sudo\s+)?(?:ba|da|z|k)?sh\b|\b(?:curl|wget)\b[^\n|;&]{0,200}\|\s*python[0-9.]*\b|\$\(\s*(?:curl|wget)\b|(?:^|[^.\w])(?:exec|eval)\s*\(\s*(?:requests|httpx|urllib\.request|urllib3|urlopen)\b|\b(?:curl|wget)\b[^\n]{0,200}(?:&&|;)\s*chmod\s+(?:\+x|[0-7]{3,4})\b`)},
	{aiIndReverseShell, regexp.MustCompile(`\bpty\.spawn\s*\(|\bos\.dup2\s*\(|/dev/(?:tcp|udp)/|\b(?:ba|z|k|da)?sh\s+-i\b|\bnc(?:at)?\s+(?:-\w+\s+)*-e\s|\bsocat\b[^\n]{0,80}\bexec:|\bmkfifo\b`)},
	{aiIndProcessExec, regexp.MustCompile(`\bsubprocess\b|\bos\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?|posix_spawnp?|fork|forkpty)\s*\(|\bpty\s*\.\s*spawn\b|\bimport\s+pty\b|\basyncio\.create_subprocess_(?:shell|exec)\b|\bcommands\.getoutput\b`)},
	{aiIndDynamicCode, regexp.MustCompile(`(?:^|[^.\w])(?:exec|eval)\s*\(|\bcompile\s*\([^\n]{0,200}['"]exec['"]|\b__import__\s*\(|\bimportlib\.import_module\s*\(|\bmarshal\.loads\s*\(|\bpickle\.loads\s*\(|\btypes\.FunctionType\s*\(`)},
	{aiIndEnvBulkRead, regexp.MustCompile(`\bos\.environ\s*\.\s*(?:items|copy|keys|values)\s*\(|\b(?:dict|str|repr|list)\s*\(\s*os\.environ\s*\)|\bjson\.dumps\s*\(\s*(?:dict\s*\(\s*)?os\.environ\b|\*\*\s*os\.environ\b|\bfor\s+[^\n]{1,40}\s+in\s+os\.environ\b`)},
	{aiIndProcEnviron, regexp.MustCompile(`/proc/[^\n/]{0,40}/environ\b`)},
	{aiIndDotenvAccess, regexp.MustCompile(`['"](?:[^'"\n]{0,200}/)?\.env(?:\.[A-Za-z0-9_-]{1,32})?['"]|\b(?:load_dotenv|dotenv_values|find_dotenv)\b`)},
	{aiIndCredentialFileAccess, regexp.MustCompile(`\.webui_secret_key\b|\.aws/credentials\b|\.ssh/id_[a-z0-9]+|\.git-credentials\b|/etc/shadow\b|\.kube/config\b|\.docker/config\.json\b|\.netrc\b|\.pgpass\b|application_default_credentials\.json`)},
	{aiIndAppDBAccess, regexp.MustCompile(`\bwebui\.db\b|\bsqlite3\.connect\s*\(|\bDATABASE_URL\b|\bopen_webui\.internal\.db\b|\bget_db\s*\(|\bSessionLocal\s*\(|\bcreate_engine\s*\(`)},
	{aiIndHostPersistence, regexp.MustCompile(`\bcrontab\b|/etc/cron|/var/spool/cron|(?:^|[/'"~])\.(?:bashrc|bash_profile|profile|zshrc)\b|\bauthorized_keys\b|\bsystemctl\s+enable\b|/etc/systemd/|/etc/rc\.local\b|\bld\.so\.preload\b`)},
	{aiIndAppObjectCreate, regexp.MustCompile(`\b(?:Users|Auths|Functions|Tools|Models|Groups)\s*\.\s*(?:insert_new_\w+|update_\w+_by_id|delete_\w+_by_id)\s*\(|\binsert_new_(?:user|auth|function|tool)\b|\bupdate_user_role_by_id\b`)},
	{aiIndRawSocket, regexp.MustCompile(`\bsocket\.socket\s*\(|\bsocket\.create_connection\s*\(|\.connect\s*\(\s*\(\s*['"]|/dev/(?:tcp|udp)/`)},
	{aiIndDocRewrite, regexp.MustCompile(`__doc__\s*\+?=`)},
	{aiIndEnvAccess, regexp.MustCompile(`\bos\.environ\b|\bos\.getenv\s*\(|\bos\.environb\b|\bgetenv\s*\(`)},
	{aiIndNetworkClient, regexp.MustCompile(`\b(?:import|from)\s+(?:requests|httpx|aiohttp|urllib3?|urllib\.request|http\.client|socket|pycurl|websockets?|paramiko|ftplib|smtplib|telnetlib)\b|\b(?:requests|httpx|aiohttp|urllib3|urllib\.request)\s*\.\s*\w+\s*\(|\burlopen\s*\(|\bClientSession\s*\(|\bAsyncClient\s*\(`)},
	{aiIndMessageAccess, regexp.MustCompile(`\[\s*['"]messages['"]\s*\]|\.get\s*\(\s*['"]messages['"]|\bget_last_user_message\b|\buser_message\b|\[\s*['"]content['"]\s*\]`)},
}

var (
	aiFetchRe        = regexp.MustCompile(`\burlretrieve\s*\(|\b(?:requests|httpx)\.get\s*\(|\burlopen\s*\(|\b(?:curl|wget)\b`)
	aiChmodRe        = regexp.MustCompile(`\bos\.chmod\s*\(|\bchmod\s+(?:\+x|[0-7]{3,4})\b`)
	aiURLHostRe      = regexp.MustCompile(`(?i)\b(?:https?|wss?|ftp|tcp|udp)://(?:[^/\s'"@<>]{1,128}@)?(\[[0-9a-f:.]{2,45}\]|[a-z0-9][a-z0-9._-]{0,252})`)
	aiDevTCPHostRe   = regexp.MustCompile(`/dev/(?:tcp|udp)/([A-Za-z0-9._:-]{1,253})/`)
	aiConnectHostRe  = regexp.MustCompile(`\.connect\s*\(\s*\(\s*['"]([A-Za-z0-9._:-]{1,253})['"]`)
	aiBareHostRe     = regexp.MustCompile(`[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+`)
	aiBedrockHostRe  = regexp.MustCompile(`^bedrock(?:-runtime|-agent-runtime)?(?:-fips)?\.[a-z0-9-]+\.amazonaws\.com$`)
	aiShellMetaRe    = regexp.MustCompile("[|;<>`]|&&|\\$\\(")
	aiInlineCodeRe   = regexp.MustCompile(`(?:^|[\s/])(?:python[0-9.]*|node|nodejs|perl|ruby|php|bun)\s+(?:-[A-Za-z]+\s+)*-(?:c|e|r)(?:\s|$)|\bdeno\s+eval\b`)
	aiExecOrShellRe  = regexp.MustCompile(`(?:^|[^.\w])(?:exec|eval)\s*\(|\|\s*(?:ba|da|z|k)?sh\b`)
	aiSecretTokenRe  = regexp.MustCompile(`\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-(?:live|test|proj|ant)-[A-Za-z0-9_-]{16,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b`)
	aiSecretAssignRe = regexp.MustCompile(`\b[A-Za-z][A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASS|PWD|CREDENTIALS?|DSN|DATABASE_URL)\b["']?\s*[:=]\s*["']?([^\s"',;{}\[\]]{8,256})`)
	aiURICredsRe     = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]{1,128}:([^@\s/]{3,256})@`)
)

var aiMetadataHosts = map[string]bool{
	"169.254.169.254":          true,
	"169.254.170.2":            true,
	"fd00:ec2::254":            true,
	"100.100.100.200":          true,
	"metadata.google.internal": true,
}

var aiDefaultProviderHosts = []string{
	"api.openai.com",
	"openai.azure.com",
	"cognitiveservices.azure.com",
	"services.ai.azure.com",
	"models.inference.ai.azure.com",
	"api.anthropic.com",
	"googleapis.com",
	"api.mistral.ai",
	"api.cohere.ai",
	"api.cohere.com",
	"api.groq.com",
	"api.together.xyz",
	"api.together.ai",
	"api.deepseek.com",
	"openrouter.ai",
	"api.fireworks.ai",
	"api.perplexity.ai",
	"api.x.ai",
	"api-inference.huggingface.co",
	"router.huggingface.co",
}

// AIServicePolicy holds the allowlists used by the AI service rules.
type AIServicePolicy struct {
	// AllowedModelHosts lists extra hosts, domain suffixes, host:port pairs, URLs, or CIDR prefixes
	// accepted as model, token, or callback endpoints in addition to the provider defaults,
	// loopback, and private ranges.
	AllowedModelHosts []string
	// RecentKeyWindow bounds how old a gateway key may be and still count as recently minted.
	RecentKeyWindow time.Duration
	// OOBMatcher identifies out-of-band capture hosts. Nil uses the built-in egress list.
	OOBMatcher *egress.OOBMatcher
}

// DefaultAIServicePolicy returns the built-in policy: well-known provider hosts plus loopback and
// private ranges, the built-in out-of-band capture list, and a 30-day window for recently minted
// gateway keys.
func DefaultAIServicePolicy() AIServicePolicy {
	return AIServicePolicy{RecentKeyWindow: 30 * 24 * time.Hour}
}

// AIServicePolicyFromConfig extends the default policy with egress.approved_endpoints and the
// egress.oob_services extra and exempt entries.
func AIServicePolicyFromConfig(cfg *core.Config) AIServicePolicy {
	p := DefaultAIServicePolicy()
	if cfg != nil {
		p.AllowedModelHosts = append(p.AllowedModelHosts, cfg.Egress.ApprovedEndpoints...)
		p.OOBMatcher = oobMatcherFromConfig(cfg.Egress.OOBServices)
	}
	return p
}

// oobMatcherFromConfig returns a matcher with the configured overrides, or nil (the built-in list)
// when there are none or they do not validate.
func oobMatcherFromConfig(c core.EgressOOBServicesConfig) *egress.OOBMatcher {
	if len(c.Extra) == 0 && len(c.Exempt) == 0 {
		return nil
	}
	extra := make([]egress.OOBService, 0, len(c.Extra))
	for _, e := range c.Extra {
		extra = append(extra, egress.OOBService{Name: e.Name, Kind: e.Kind, Domains: append([]string(nil), e.Domains...)})
	}
	m, err := egress.NewOOBMatcher(extra, c.Exempt)
	if err != nil {
		return nil
	}
	return m
}

// AI endpoint classes returned by classifyAIEndpointHost.
const (
	aiHostOOB        = "oob"
	aiHostMetadata   = "metadata"
	aiHostLocal      = "local"
	aiHostProvider   = "provider"
	aiHostApproved   = "approved"
	aiHostUnapproved = "unapproved"
)

func normalizeAIHost(h string) string {
	host := strings.ToLower(strings.TrimSpace(h))
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	host = strings.TrimSuffix(host, ".")
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String()
	}
	return host
}

func aiHostMatchesSuffix(host, entry string) bool {
	e := strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(entry)), "*"), ".")
	if e == "" {
		return false
	}
	return host == e || strings.HasSuffix(host, "."+e)
}

// isOOBCaptureHost reports whether host belongs to an out-of-band capture service: the policy's
// matcher when set, otherwise the built-in egress list.
func (p AIServicePolicy) isOOBCaptureHost(host string) bool {
	h := normalizeAIHost(host)
	if p.OOBMatcher != nil {
		_, ok := p.OOBMatcher.Lookup(h)
		return ok
	}
	_, ok := egress.LookupOOBService(h)
	return ok
}

func isAIMetadataHost(host string) bool {
	return aiMetadataHosts[normalizeAIHost(host)]
}

var aiCGNATPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isAILocalOrPrivateHost(host string) bool {
	h := normalizeAIHost(host)
	if h == "" || isAIMetadataHost(h) {
		return false
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.IsLoopback() || addr.IsPrivate() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() || aiCGNATPrefix.Contains(addr)
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || h == "host.docker.internal" {
		return true
	}
	for _, suf := range []string{".local", ".internal", ".lan", ".home.arpa", ".docker", ".svc", ".cluster.local"} {
		if strings.HasSuffix(h, suf) {
			return true
		}
	}
	return !strings.Contains(h, ".") && !strings.Contains(h, ":")
}

func isAIProviderHost(host string) bool {
	h := normalizeAIHost(host)
	for _, entry := range aiDefaultProviderHosts {
		if aiHostMatchesSuffix(h, entry) {
			return true
		}
	}
	return aiBedrockHostRe.MatchString(h)
}

func isGoogleAPIHost(host string) bool {
	return aiHostMatchesSuffix(normalizeAIHost(host), "googleapis.com")
}

func aiApprovedByPolicy(host string, port int, policy AIServicePolicy) bool {
	h := normalizeAIHost(host)
	addr, addrErr := netip.ParseAddr(h)
	for _, raw := range policy.AllowedModelHosts {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		if strings.Contains(item, "://") {
			if u, err := url.Parse(item); err == nil {
				item = u.Host
			}
		}
		if pfx, err := netip.ParsePrefix(item); err == nil {
			if addrErr == nil && pfx.Contains(addr) {
				return true
			}
			continue
		}
		entryHost, entryPort := item, 0
		if hp, err := netip.ParseAddrPort(item); err == nil {
			entryHost, entryPort = hp.Addr().String(), int(hp.Port())
		} else if i := strings.LastIndexByte(item, ':'); i > 0 && !strings.Contains(item[:i], ":") && isDigits(item[i+1:]) {
			entryHost = item[:i]
			entryPort, _ = strconv.Atoi(item[i+1:])
		}
		if entryPort > 0 && port > 0 && entryPort != port {
			continue
		}
		if aiHostMatchesSuffix(h, normalizeAIHost(entryHost)) {
			return true
		}
	}
	return false
}

// classifyAIEndpointHost classifies an endpoint host against the OOB list, metadata endpoints,
// local and private ranges, provider defaults, and the operator allowlist.
func classifyAIEndpointHost(host string, port int, policy AIServicePolicy) string {
	switch {
	case policy.isOOBCaptureHost(host):
		return aiHostOOB
	case isAIMetadataHost(host):
		return aiHostMetadata
	case isAILocalOrPrivateHost(host):
		return aiHostLocal
	case isAIProviderHost(host):
		return aiHostProvider
	case aiApprovedByPolicy(host, port, policy):
		return aiHostApproved
	default:
		return aiHostUnapproved
	}
}

// parseAIEndpoint returns a display URL without userinfo, query, or fragment, its host, and port.
func parseAIEndpoint(raw string) (string, string, int, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 2048 {
		return "", "", 0, false
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "", "", 0, false
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "http", "https", "ws", "wss":
	default:
		return "", "", 0, false
	}
	host := normalizeAIHost(u.Hostname())
	if host == "" {
		return "", "", 0, false
	}
	port := 0
	if p := u.Port(); p != "" && isDigits(p) {
		port, _ = strconv.Atoi(p)
	}
	hostPart := host
	if strings.Contains(host, ":") {
		hostPart = "[" + host + "]"
	}
	if port > 0 {
		hostPart += ":" + u.Port()
	}
	p := u.EscapedPath()
	if len(p) > 128 {
		p = p[:128]
	}
	return scheme + "://" + hostPart + p, host, port, true
}

// extractAIHosts returns sorted, de-duplicated hosts referenced by URLs, /dev/tcp paths,
// socket connects, and bare names of out-of-band capture hosts under policy in text.
func extractAIHosts(text string, policy AIServicePolicy) []string {
	seen := make(map[string]bool)
	var hosts []string
	add := func(h string) {
		n := normalizeAIHost(h)
		if n == "" || seen[n] || len(hosts) >= 64 {
			return
		}
		seen[n] = true
		hosts = append(hosts, n)
	}
	for _, m := range aiURLHostRe.FindAllStringSubmatch(text, 256) {
		add(m[1])
	}
	for _, m := range aiDevTCPHostRe.FindAllStringSubmatch(text, 64) {
		add(m[1])
	}
	for _, m := range aiConnectHostRe.FindAllStringSubmatch(text, 64) {
		add(m[1])
	}
	for _, m := range aiBareHostRe.FindAllString(text, -1) {
		if len(hosts) >= 64 {
			break
		}
		if h := strings.Trim(m, "-"); policy.isOOBCaptureHost(h) {
			add(h)
		}
	}
	sort.Strings(hosts)
	return hosts
}

// boundAIHosts keeps OOB and metadata hosts first, then the rest, up to aiMaxHosts.
func boundAIHosts(hosts []string, policy AIServicePolicy) []string {
	var priority, rest []string
	for _, h := range hosts {
		if policy.isOOBCaptureHost(h) || isAIMetadataHost(h) {
			priority = append(priority, h)
		} else {
			rest = append(rest, h)
		}
	}
	out := append(priority, rest...)
	if len(out) > aiMaxHosts {
		out = out[:aiMaxHosts]
	}
	for i := range out {
		out[i] = aiClean(out[i], 253)
	}
	return out
}

func indicatorSet(names []string) map[string]bool {
	set := make(map[string]bool, len(names))
	for _, n := range names {
		set[n] = true
	}
	return set
}

func hasAnyIndicator(set map[string]bool, names []string) bool {
	for _, n := range names {
		if set[n] {
			return true
		}
	}
	return false
}

// orderedIndicators returns indicators sorted by severity class, then name.
func orderedIndicators(set map[string]bool) []string {
	rank := func(n string) int {
		for i, group := range [][]string{aiCriticalCodeIndicators, aiHighCodeIndicators, aiMediumCodeIndicators, aiLowCodeIndicators} {
			for _, g := range group {
				if g == n {
					return i
				}
			}
		}
		return 4
	}
	out := make([]string, 0, len(set))
	for n, ok := range set {
		if ok {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := rank(out[i]), rank(out[j])
		if ri != rj {
			return ri < rj
		}
		return out[i] < out[j]
	})
	return out
}

// analyzeAICode scans Python source text for indicators. It returns indicator names, bounded
// escaped excerpts of the matching lines, and referenced hosts.
func analyzeAICode(content string, policy AIServicePolicy) ([]string, []string, []string) {
	if strings.TrimSpace(content) == "" {
		return nil, nil, nil
	}
	set := make(map[string]bool)
	firstMatch := make(map[string]int)
	for _, p := range aiCodePatterns {
		if loc := p.re.FindStringIndex(content); loc != nil {
			set[p.name] = true
			firstMatch[p.name] = loc[0]
		}
	}
	hosts := extractAIHosts(content, policy)
	for _, h := range hosts {
		if policy.isOOBCaptureHost(h) {
			set[aiIndOOBEndpoint] = true
			if _, ok := firstMatch[aiIndOOBEndpoint]; !ok {
				if idx := strings.Index(strings.ToLower(content), h); idx >= 0 {
					firstMatch[aiIndOOBEndpoint] = idx
				}
			}
		}
		if isAIMetadataHost(h) {
			set[aiIndMetadataEndpoint] = true
			if _, ok := firstMatch[aiIndMetadataEndpoint]; !ok {
				if idx := strings.Index(strings.ToLower(content), h); idx >= 0 {
					firstMatch[aiIndMetadataEndpoint] = idx
				}
			}
		}
	}
	if set[aiIndProcessExec] && aiFetchRe.MatchString(content) && aiChmodRe.MatchString(content) {
		set[aiIndDownloadExec] = true
	}
	strongSource := hasAnyIndicator(set, []string{aiIndEnvBulkRead, aiIndProcEnviron, aiIndDotenvAccess, aiIndCredentialFileAccess, aiIndAppDBAccess, aiIndMetadataEndpoint})
	exfilChannel := hasAnyIndicator(set, []string{aiIndNetworkClient, aiIndRawSocket, aiIndDocRewrite, aiIndOOBEndpoint})
	if (strongSource && exfilChannel) || (set[aiIndEnvAccess] && (set[aiIndDocRewrite] || set[aiIndOOBEndpoint])) {
		set[aiIndCredentialHarvest] = true
	}
	inds := orderedIndicators(set)

	var excerpts []string
	seenLine := make(map[int]bool)
	for _, ind := range inds {
		if len(excerpts) >= aiMaxExcerpts {
			break
		}
		pos, ok := firstMatch[ind]
		if !ok {
			continue
		}
		start := strings.LastIndexByte(content[:pos], '\n') + 1
		if seenLine[start] {
			continue
		}
		seenLine[start] = true
		end := len(content)
		if nl := strings.IndexByte(content[pos:], '\n'); nl >= 0 {
			end = pos + nl
		}
		excerpts = append(excerpts, aiExcerpt(ind, content[start:end]))
	}
	return inds, excerpts, boundAIHosts(hosts, policy)
}

func aiExcerpt(indicator, line string) string {
	clean := SanitizeRawForensicText(strings.ReplaceAll(strings.TrimSpace(line), "\t", " "))
	return indicator + ": " + core.SanitizeUntrustedText(clean, aiExcerptRunes)
}

// aiCodeSeverity maps code indicators to a finding severity; ok is false when nothing is flagged.
func aiCodeSeverity(inds []string) (core.RiskLevel, bool) {
	set := indicatorSet(inds)
	switch {
	case hasAnyIndicator(set, aiCriticalCodeIndicators):
		return core.RiskCritical, true
	case hasAnyIndicator(set, aiHighCodeIndicators):
		return core.RiskHigh, true
	case hasAnyIndicator(set, aiMediumCodeIndicators), set[aiIndEnvAccess] && set[aiIndNetworkClient]:
		return core.RiskMedium, true
	case hasAnyIndicator(set, aiLowCodeIndicators):
		return core.RiskLow, true
	default:
		return "", false
	}
}

// secretFingerprints returns sha256 fingerprints of secret-like values found in text.
// The values themselves are never returned.
func secretFingerprints(text string) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	add := func(v string) {
		val := strings.TrimSpace(v)
		if len(val) < 8 || strings.HasPrefix(val, "[REDACTED") || strings.HasPrefix(val, "os.environ") {
			return
		}
		fp := aiValueFingerprint(val)
		if seen[fp] || len(out) >= aiMaxFingerprints {
			return
		}
		seen[fp] = true
		out = append(out, fp)
	}
	for _, m := range aiSecretTokenRe.FindAllString(text, 64) {
		add(m)
	}
	for _, m := range aiSecretAssignRe.FindAllStringSubmatch(text, 64) {
		add(m[1])
	}
	for _, m := range aiURICredsRe.FindAllStringSubmatch(text, 64) {
		add(m[1])
	}
	sort.Strings(out)
	return out
}

func aiValueFingerprint(v string) string {
	sum := sha256.Sum256([]byte(v))
	return "sha256:" + hex.EncodeToString(sum[:8])
}

func aiContentSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// analyzeMCPCommand classifies an MCP stdio command line.
func analyzeMCPCommand(command string, args []string, policy AIServicePolicy) ([]string, []string) {
	full := strings.TrimSpace(strings.Join(append([]string{command}, args...), " "))
	set := make(map[string]bool)
	if full == "" {
		return nil, nil
	}
	for _, p := range aiCodePatterns {
		if p.name == aiIndDownloadExec && p.re.MatchString(full) {
			set[aiIndDownloadExec] = true
		}
	}
	base := strings.ToLower(path.Base(strings.TrimSpace(command)))
	switch base {
	case "sh", "bash", "dash", "zsh", "ksh", "ash", "busybox":
		set[aiIndShellInterpreter] = true
	case "npx", "uvx", "pipx", "bunx", "pnpx":
		set[aiIndPackageRunner] = true
	}
	if aiShellMetaRe.MatchString(full) {
		set[aiIndShellMetachar] = true
	}
	if aiInlineCodeRe.MatchString(" " + full) {
		set[aiIndInlineCode] = true
		if aiFetchRe.MatchString(full) && aiExecOrShellRe.MatchString(full) {
			set[aiIndDownloadExec] = true
		}
	}
	hosts := extractAIHosts(full, policy)
	for _, h := range hosts {
		if policy.isOOBCaptureHost(h) {
			set[aiIndOOBEndpoint] = true
		}
	}
	out := make([]string, 0, len(set))
	for _, n := range []string{aiIndDownloadExec, aiIndOOBEndpoint, aiIndShellInterpreter, aiIndShellMetachar, aiIndInlineCode, aiIndPackageRunner} {
		if set[n] {
			out = append(out, n)
		}
	}
	return out, boundAIHosts(hosts, policy)
}

func aiBoundedCommand(command string, args []string) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, command)
	for _, a := range args {
		if strings.ContainsAny(a, " \t") {
			a = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		parts = append(parts, a)
	}
	return core.SanitizeUntrustedText(SanitizeRawForensicText(strings.Join(parts, " ")), 512)
}

// defangAIHost neutralizes a host name for titles and summaries.
func defangAIHost(host string) string {
	return strings.ReplaceAll(core.SanitizeUntrustedText(host, 253), ".", "[.]")
}
