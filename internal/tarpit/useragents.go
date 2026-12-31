package tarpit

import (
	"bytes"
	_ "embed"
	"fmt"
	"slices"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// maxUserAgentBytes bounds how much of an attacker-supplied User-Agent the detector inspects.
const maxUserAgentBytes = 512

//go:embed data/crawlers.yaml
var embeddedCrawlerCatalog []byte

// CrawlerIdentity is a crawler or fetcher identity that a User-Agent can claim.
type CrawlerIdentity struct {
	Name     string   `yaml:"name" json:"name"`
	Operator string   `yaml:"operator" json:"operator"`
	Kind     string   `yaml:"kind" json:"kind"`
	Tokens   []string `yaml:"tokens" json:"tokens"`
	Aliases  []string `yaml:"aliases,omitempty" json:"aliases,omitempty"`
}

type crawlerCatalogFile struct {
	Version  string            `yaml:"version"`
	Crawlers []CrawlerIdentity `yaml:"crawlers"`
}

var validCrawlerKinds = map[string]bool{
	"ai_crawler":     true,
	"ai_fetcher":     true,
	"search_crawler": true,
	"seo_crawler":    true,
}

var (
	crawlerCatalogOnce sync.Once
	crawlerCatalog     crawlerCatalogFile
	crawlerCatalogErr  error
)

func loadCrawlerCatalog() (crawlerCatalogFile, error) {
	crawlerCatalogOnce.Do(func() {
		crawlerCatalog, crawlerCatalogErr = parseCrawlerCatalog(embeddedCrawlerCatalog)
	})
	return crawlerCatalog, crawlerCatalogErr
}

// CrawlerCatalogVersion returns the version of the embedded crawler identity list.
func CrawlerCatalogVersion() string {
	cat, _ := loadCrawlerCatalog()
	return cat.Version
}

// KnownCrawlers returns a copy of the embedded crawler identity list.
func KnownCrawlers() []CrawlerIdentity {
	cat, _ := loadCrawlerCatalog()
	out := make([]CrawlerIdentity, 0, len(cat.Crawlers))
	for _, c := range cat.Crawlers {
		c.Tokens = append([]string(nil), c.Tokens...)
		c.Aliases = append([]string(nil), c.Aliases...)
		out = append(out, c)
	}
	return out
}

func parseCrawlerCatalog(raw []byte) (crawlerCatalogFile, error) {
	var cat crawlerCatalogFile
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cat); err != nil {
		return crawlerCatalogFile{}, fmt.Errorf("tarpit: parse crawler catalog: %w", err)
	}
	if strings.TrimSpace(cat.Version) == "" {
		return crawlerCatalogFile{}, fmt.Errorf("tarpit: crawler catalog has no version")
	}
	names := make(map[string]bool, len(cat.Crawlers))
	tokenOwner := make(map[string]string)
	for i := range cat.Crawlers {
		c := &cat.Crawlers[i]
		c.Name = strings.TrimSpace(c.Name)
		key := strings.ToLower(c.Name)
		if key == "" {
			return crawlerCatalogFile{}, fmt.Errorf("tarpit: crawler catalog entry %d has no name", i)
		}
		if names[key] {
			return crawlerCatalogFile{}, fmt.Errorf("tarpit: crawler catalog lists %q twice", c.Name)
		}
		names[key] = true
		if !validCrawlerKinds[c.Kind] {
			return crawlerCatalogFile{}, fmt.Errorf("tarpit: crawler %q has unknown kind %q", c.Name, c.Kind)
		}
		if len(c.Tokens) == 0 {
			return crawlerCatalogFile{}, fmt.Errorf("tarpit: crawler %q has no tokens", c.Name)
		}
		for j, tok := range c.Tokens {
			tok = strings.ToLower(strings.TrimSpace(tok))
			if len(tok) < 4 || !isCatalogToken(tok) {
				return crawlerCatalogFile{}, fmt.Errorf("tarpit: crawler %q has invalid token %q", c.Name, c.Tokens[j])
			}
			if owner, dup := tokenOwner[tok]; dup {
				return crawlerCatalogFile{}, fmt.Errorf("tarpit: token %q is listed for %q and %q", tok, owner, c.Name)
			}
			tokenOwner[tok] = c.Name
			c.Tokens[j] = tok
		}
		for j, alias := range c.Aliases {
			alias = strings.ToLower(strings.TrimSpace(alias))
			if alias == "" || !isCatalogToken(alias) {
				return crawlerCatalogFile{}, fmt.Errorf("tarpit: crawler %q has invalid alias %q", c.Name, c.Aliases[j])
			}
			c.Aliases[j] = alias
		}
	}
	// Matching is first-match by substring, so a token must not contain another crawler's token.
	for tok, owner := range tokenOwner {
		for other, otherOwner := range tokenOwner {
			if tok != other && owner != otherOwner && strings.Contains(tok, other) {
				return crawlerCatalogFile{}, fmt.Errorf("tarpit: token %q (%s) contains token %q (%s)", tok, owner, other, otherOwner)
			}
		}
	}
	return cat, nil
}

func isCatalogToken(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			continue
		}
		return false
	}
	return s != ""
}

// crawlerByName resolves a crawler name or alias (case-insensitive) to its catalog name.
func crawlerByName(name string) (string, bool) {
	want := strings.ToLower(strings.TrimSpace(name))
	if want == "" {
		return "", false
	}
	cat, _ := loadCrawlerCatalog()
	for _, c := range cat.Crawlers {
		if strings.ToLower(c.Name) == want {
			return c.Name, true
		}
		for _, alias := range c.Aliases {
			if alias == want {
				return c.Name, true
			}
		}
	}
	return "", false
}

func matchCrawlerIdentity(uaLower string) string {
	if uaLower == "" {
		return ""
	}
	cat, _ := loadCrawlerCatalog()
	for _, c := range cat.Crawlers {
		for _, tok := range c.Tokens {
			if strings.Contains(uaLower, tok) {
				return c.Name
			}
		}
	}
	return ""
}

// userAgentProfile holds the User-Agent markers of one request.
type userAgentProfile struct {
	crawler       string // claimed crawler identity from the embedded catalog
	declaredBot   bool   // another crawler that names itself and gives the address of its operator
	scanner       bool   // known scanner tooling
	agentTooling  bool   // AI SDK or agent framework marker
	harness       bool   // LLM harness or coding-agent CLI product token
	artex         bool   // publicly reported ARTEX framework product token
	genericClient bool   // generic HTTP library; weak on its own

	// Reported tool names that ordinary software may also use. They weigh as a generic client until the
	// same source shows offensive behavior.
	genericFramework bool
	genericScanner   bool
	// strixFixed is the fixed browser User-Agent of the Strix container, a real Chrome release on Linux.
	strixFixed bool
}

// strixFixedUserAgent is the User-Agent set in the Strix browser container.
const strixFixedUserAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

var scannerUAMarkers = []string{
	"nuclei", "sqlmap", "nikto", "ffuf", "fuzz faster u fool", "gobuster",
	"feroxbuster", "dirbuster", "zgrab", "masscan",
	"nmap", "wpscan", "acunetix", "nessus",
}

// scannerUAProducts lists exact product tokens of scanners for exposed AI services and API keys. They are
// single-purpose scanners rather than agent frameworks, so they raise the scanner score only.
var scannerUAProducts = map[string]bool{
	"vllm-scanner":     true,
	"oh-llama":         true,
	"ollamanokeycheck": true,
	"apihunt":          true,
	"llamascan":        true,
}

// "azure-toolkit" is a default of one ARTEX tool and "scanner-go" of an Ollama scanner, but both are names
// anyone could give an internal script.
const (
	genericFrameworkUAProduct = "azure-toolkit"
	genericScannerUAProduct   = "scanner-go"
)

// agentUAMarkers are matched as substrings, after crawler identities, so declared crawlers such as
// ChatGPT-User or ClaudeBot do not count as agent tooling.
var agentUAMarkers = []string{
	"openai", "anthropic", "claude", "chatgpt", "langchain",
	"llamaindex", "autogen", "crewai", "smolagents", "mcp-client",
	"pydantic-ai",
}

// Product tokens (the name before "/" in a User-Agent) are matched exactly.
var harnessUAProducts = map[string]bool{
	"deepseek-harness": true,
	"codex_cli_rs":     true,
}

// artexUAProducts lists exact User-Agent product tokens observed in ARTEX and peer autonomous
// AI pentesting frameworks (PentAGI, HexStrike AI, Cairn, CAI, Strix, XBOW, Burp AI, Nebula, CyberStrikeAI).
// "HexStrike/7.0" matches the "hexstrike" entry; "cyberstrike" is matched only with a version, see profileUserAgent.
// isARTEXProduct matches the parts of ARTEX and its offshoots.
var artexUAProducts = map[string]bool{
	"artexverify":      true,
	"artexfleet-recon": true,
	"spa-api-recon":    true,
	"aiscan":           true,
	"ai-mass-rce":      true,
	"infra-hunt":       true,

	"reconprobe":               true,
	"hexstrike-http-framework": true,
	"hexstrike-browseragent":   true,
	"cyberstrikeai":            true,
	"cyberstrikeai-webshell":   true,

	"norma":           true,
	"pentagi":         true,
	"hexstrike":       true,
	"hexstrike-ai":    true,
	"cairn":           true,
	"cai-agent":       true,
	"strix":           true,
	"xbow":            true,
	"burp-ai":         true,
	"nebula-agent":    true,
	"pentestgpt":      true,
	"autogpt-pentest": true,
}

var genericClientUAProducts = map[string]bool{
	"python-requests":   true,
	"python-httpx":      true,
	"python-urllib":     true,
	"aiohttp":           true,
	"curl":              true,
	"wget":              true,
	"go-http-client":    true,
	"okhttp":            true,
	"axios":             true,
	"node-fetch":        true,
	"undici":            true,
	"java":              true,
	"java-http-client":  true,
	"apache-httpclient": true,
	"libwww-perl":       true,
	"guzzlehttp":        true,
	"httpie":            true,
	"postmanruntime":    true,
}

// artexNames are the names of ARTEX and its offshoots. Each part and each run of them adds something of its own.
var artexNames = []string{"artex", "artx", "scopeweaver", "scopesweaver", "antifox"}

// isARTEXProduct matches "artex" and "artex-<part>", not "artexhibition".
func isARTEXProduct(product string) bool {
	return slices.ContainsFunc(artexNames, func(name string) bool {
		part, ok := strings.CutPrefix(product, name)
		return ok && (part == "" || part[0] < 'a' || part[0] > 'z')
	})
}

func profileUserAgent(raw string) userAgentProfile {
	if len(raw) > maxUserAgentBytes {
		raw = raw[:maxUserAgentBytes]
	}
	uaLower := strings.ToLower(strings.TrimSpace(raw))
	if uaLower == "" {
		return userAgentProfile{}
	}
	p := userAgentProfile{
		crawler: matchCrawlerIdentity(uaLower),
		scanner: slices.ContainsFunc(scannerUAMarkers, func(m string) bool { return startsWord(uaLower, m) }),
		artex:   strings.Contains(uaLower, "artex_ua"), // the name of the setting, sent in place of its value
	}
	p.declaredBot = p.crawler == "" && !p.scanner && strings.Contains(uaLower, "http") && reDeclaredBot.MatchString(uaLower)
	p.strixFixed = strings.TrimSpace(raw) == strixFixedUserAgent
	if p.crawler == "" {
		p.agentTooling = containsAnyMarker(uaLower, agentUAMarkers)
	}
	generic := false
	for _, product := range userAgentProducts(uaLower) {
		switch {
		case harnessUAProducts[product]:
			p.harness = true
		case artexUAProducts[product], isARTEXProduct(product):
			p.artex = true
		case product == "cyberstrike":
			// Also the name of unrelated products; the reported form is cyberstrike/<version>.
			p.artex = p.artex || strings.Contains(uaLower, "cyberstrike/")
		case scannerUAProducts[product]:
			p.scanner = true
		case product == genericFrameworkUAProduct:
			p.genericFramework = true
			generic = true
		case product == genericScannerUAProduct:
			p.genericScanner = true
			generic = true
		case genericClientUAProducts[product]:
			generic = true
		}
	}
	p.genericClient = generic && p.crawler == "" && !p.scanner && !p.agentTooling && !p.harness && !p.artex
	return p
}

// UserAgentAssessment summarizes deterministic User-Agent classification markers for external callers
// (such as internal/anomaly evaluating Tier-2 trap events or external sensor webhooks).
type UserAgentAssessment struct {
	Crawler       string   `json:"crawler,omitempty"`
	Scanner       bool     `json:"scanner"`
	AgentTooling  bool     `json:"agent_tooling"`
	Harness       bool     `json:"harness"`
	Artex         bool     `json:"artex"`
	GenericClient bool     `json:"generic_client"`
	Signals       []string `json:"signals,omitempty"`
}

// ClassifyUserAgent inspects a raw User-Agent header using the embedded crawler catalog and
// offensive-agent / scanner / harness marker tables.
func ClassifyUserAgent(raw string) UserAgentAssessment {
	p := profileUserAgent(raw)
	out := UserAgentAssessment{
		Crawler:       p.crawler,
		Scanner:       p.scanner,
		AgentTooling:  p.agentTooling,
		Harness:       p.harness,
		Artex:         p.artex,
		GenericClient: p.genericClient,
	}
	if p.agentTooling {
		out.Signals = append(out.Signals, "agent_or_tool_header")
	}
	if p.harness {
		out.Signals = append(out.Signals, "harness_ua")
	}
	if p.artex {
		out.Signals = append(out.Signals, "artex_framework_ua")
	}
	if p.scanner {
		out.Signals = append(out.Signals, "known_scanner_signature")
	}
	if p.genericClient {
		out.Signals = append(out.Signals, "generic_http_client_ua")
	}
	return out
}

// startsWord reports whether a word of the User-Agent begins with marker. "openmap" is no nmap.
func startsWord(uaLower, marker string) bool {
	for from := 0; ; {
		i := strings.Index(uaLower[from:], marker)
		if i < 0 {
			return false
		}
		if from += i; from == 0 || uaLower[from-1] < 'a' || uaLower[from-1] > 'z' {
			return true
		}
		from++
	}
}

func containsAnyMarker(uaLower string, markers []string) bool {
	for _, m := range markers {
		if strings.Contains(uaLower, m) {
			return true
		}
	}
	return false
}

// userAgentProducts splits a lowercased User-Agent into product names, e.g.
// "python/3.12 aiohttp/3.9.5" -> ["python", "aiohttp"].
func userAgentProducts(uaLower string) []string {
	fields := strings.FieldsFunc(uaLower, func(r rune) bool {
		switch r {
		case ' ', '\t', ';', '(', ')', ',', '[', ']', '{', '}', '"', '\'', '+':
			return true
		}
		return false
	})
	if len(fields) > 32 {
		fields = fields[:32]
	}
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if i := strings.IndexByte(f, '/'); i >= 0 {
			f = f[:i]
		}
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}
