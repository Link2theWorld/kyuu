package egress

import (
	"bytes"
	_ "embed"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// OOBCategory is the endpoint class of out-of-band capture services.
const OOBCategory = "oob_capture_service"

// Kinds of out-of-band capture services.
const (
	OOBKindRequestBin  = "request_bin"
	OOBKindOAST        = "oast"
	OOBKindQuickTunnel = "quick_tunnel"
	OOBKindDNSLog      = "dnslog"
)

const (
	maxOOBExtraServices = 256
	maxOOBPatterns      = 2048
	maxOOBHostInput     = 2048
)

//go:embed data/oob_services.yaml
var embeddedOOBServices []byte

// OOBService is one entry of the oob_capture_service list.
type OOBService struct {
	Name    string   `yaml:"name" json:"name"`
	Kind    string   `yaml:"kind" json:"kind"`
	Domains []string `yaml:"domains" json:"domains"`
	// Matched is the list domain that matched in a lookup, e.g. "oast.fun" or "*.trycloudflare.com".
	Matched string `yaml:"-" json:"matched,omitempty"`
}

type oobListFile struct {
	Version         string       `yaml:"version"`
	Category        string       `yaml:"category"`
	Services        []OOBService `yaml:"services"`
	ProductionRoots []string     `yaml:"production_roots"`
}

var validOOBKinds = map[string]bool{
	OOBKindRequestBin:  true,
	OOBKindOAST:        true,
	OOBKindQuickTunnel: true,
	OOBKindDNSLog:      true,
}

// oobPatternRef points from a normalized domain to the service and raw list pattern.
type oobPatternRef struct {
	service int
	raw     string
}

// OOBMatcher matches hostnames against the oob_capture_service list plus user extras and exemptions.
// A domain entry matches itself and its subdomains on a label boundary; "*.example.com" matches subdomains only.
type OOBMatcher struct {
	version     string
	services    []OOBService
	exact       map[string]oobPatternRef // domain and subdomains
	wildcard    map[string]oobPatternRef // subdomains only
	exemptExact map[string]bool
	exemptWild  map[string]bool
	extraCount  int // user extra domains added; at most maxOOBPatterns
}

var (
	defaultOOBOnce    sync.Once
	defaultOOBMatcher *OOBMatcher
	defaultOOBErr     error
)

// DefaultOOBMatcher returns the matcher for the embedded list without user overrides.
func DefaultOOBMatcher() (*OOBMatcher, error) {
	defaultOOBOnce.Do(func() {
		defaultOOBMatcher, defaultOOBErr = NewOOBMatcher(nil, nil)
	})
	return defaultOOBMatcher, defaultOOBErr
}

// LookupOOBService reports whether host (a hostname, host:port or URL) belongs to the embedded
// oob_capture_service list and returns the matching service.
func LookupOOBService(host string) (OOBService, bool) {
	m, err := DefaultOOBMatcher()
	if err != nil {
		return OOBService{}, false
	}
	return m.Lookup(host)
}

// OOBListVersion returns the version of the embedded oob_capture_service list.
func OOBListVersion() string {
	m, err := DefaultOOBMatcher()
	if err != nil {
		return ""
	}
	return m.version
}

// NewOOBMatcher builds a matcher from the embedded list, user extras and user exemptions.
func NewOOBMatcher(extra []OOBService, exempt []string) (*OOBMatcher, error) {
	list, err := parseOOBList(embeddedOOBServices)
	if err != nil {
		return nil, err
	}
	if len(extra) > maxOOBExtraServices {
		return nil, fmt.Errorf("egress: oob_services.extra lists more than %d services", maxOOBExtraServices)
	}
	m := &OOBMatcher{
		version:     list.Version,
		exact:       make(map[string]oobPatternRef),
		wildcard:    make(map[string]oobPatternRef),
		exemptExact: make(map[string]bool),
		exemptWild:  make(map[string]bool),
	}
	for _, svc := range list.Services {
		if err := m.add(svc, false); err != nil {
			return nil, err
		}
	}
	for i, svc := range extra {
		svc.Name = core.SanitizeUntrustedText(strings.TrimSpace(svc.Name), 64)
		svc.Kind = strings.ToLower(strings.TrimSpace(svc.Kind))
		if !validOOBKinds[svc.Kind] {
			return nil, fmt.Errorf("egress: oob_services.extra[%d]: kind must be one of request_bin, oast, quick_tunnel, dnslog", i)
		}
		if len(svc.Domains) == 0 {
			return nil, fmt.Errorf("egress: oob_services.extra[%d]: no domains", i)
		}
		if svc.Name == "" {
			svc.Name = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(svc.Domains[0])), "*.")
		}
		if err := m.add(svc, true); err != nil {
			return nil, fmt.Errorf("egress: oob_services.extra[%d]: %w", i, err)
		}
	}
	for i, raw := range exempt {
		domain, wild, err := parseOOBPattern(raw)
		if err != nil {
			return nil, fmt.Errorf("egress: oob_services.exempt[%d]: %w", i, err)
		}
		if wild {
			m.exemptWild[domain] = true
		} else {
			m.exemptExact[domain] = true
		}
	}
	return m, nil
}

func (m *OOBMatcher) add(svc OOBService, override bool) error {
	idx := len(m.services)
	stored := OOBService{Name: svc.Name, Kind: svc.Kind}
	for _, raw := range svc.Domains {
		domain, wild, err := parseOOBPattern(raw)
		if err != nil {
			return err
		}
		if override {
			if m.extraCount >= maxOOBPatterns {
				return fmt.Errorf("more than %d domains", maxOOBPatterns)
			}
			m.extraCount++
		}
		target := m.exact
		if wild {
			target = m.wildcard
		}
		if _, dup := target[domain]; dup && !override {
			return fmt.Errorf("domain %q is listed twice", raw)
		}
		pattern := domain
		if wild {
			pattern = "*." + domain
		}
		target[domain] = oobPatternRef{service: idx, raw: pattern}
		stored.Domains = append(stored.Domains, pattern)
	}
	m.services = append(m.services, stored)
	return nil
}

func parseOOBList(raw []byte) (oobListFile, error) {
	var list oobListFile
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&list); err != nil {
		return oobListFile{}, fmt.Errorf("egress: parse oob service list: %w", err)
	}
	if strings.TrimSpace(list.Version) == "" {
		return oobListFile{}, fmt.Errorf("egress: oob service list has no version")
	}
	if list.Category != OOBCategory {
		return oobListFile{}, fmt.Errorf("egress: oob service list category %q, want %q", list.Category, OOBCategory)
	}
	if len(list.Services) == 0 {
		return oobListFile{}, fmt.Errorf("egress: oob service list is empty")
	}
	names := make(map[string]bool, len(list.Services))
	for i, svc := range list.Services {
		if strings.TrimSpace(svc.Name) == "" || names[strings.ToLower(svc.Name)] {
			return oobListFile{}, fmt.Errorf("egress: oob service list entry %d: missing or duplicate name", i)
		}
		names[strings.ToLower(svc.Name)] = true
		if !validOOBKinds[svc.Kind] {
			return oobListFile{}, fmt.Errorf("egress: oob service %q: unknown kind %q", svc.Name, svc.Kind)
		}
		if len(svc.Domains) == 0 {
			return oobListFile{}, fmt.Errorf("egress: oob service %q: no domains", svc.Name)
		}
	}
	// No entry may cover a production root or its subdomains.
	for _, root := range list.ProductionRoots {
		rootDomain, wild, err := parseOOBPattern(root)
		if err != nil || wild {
			return oobListFile{}, fmt.Errorf("egress: oob service list: invalid production root %q", root)
		}
		for _, svc := range list.Services {
			for _, raw := range svc.Domains {
				domain, wildEntry, err := parseOOBPattern(raw)
				if err != nil {
					return oobListFile{}, fmt.Errorf("egress: oob service %q: %w", svc.Name, err)
				}
				for _, probe := range []string{rootDomain, "probe." + rootDomain} {
					if oobPatternMatches(domain, wildEntry, probe) {
						return oobListFile{}, fmt.Errorf("egress: oob service %q entry %q covers production root %q", svc.Name, raw, root)
					}
				}
			}
		}
	}
	return list, nil
}

// parseOOBPattern validates a list domain ("example.com" or "*.example.com") and returns it without "*.".
func parseOOBPattern(raw string) (string, bool, error) {
	p := strings.ToLower(strings.TrimSpace(raw))
	p = strings.TrimSuffix(p, ".")
	wild := false
	if strings.HasPrefix(p, "*.") {
		wild = true
		p = p[2:]
	}
	if p == "" || strings.Contains(p, "*") {
		return "", false, fmt.Errorf("invalid domain %q", truncateForError(raw))
	}
	if net.ParseIP(p) != nil {
		return "", false, fmt.Errorf("invalid domain %q: IP addresses are not supported", truncateForError(raw))
	}
	if !isValidHostname(p) || strings.Count(p, ".") < 1 {
		return "", false, fmt.Errorf("invalid domain %q: use a registrable domain or a subdomain", truncateForError(raw))
	}
	return p, wild, nil
}

func oobPatternMatches(domain string, wild bool, host string) bool {
	if host == domain {
		return !wild
	}
	return strings.HasSuffix(host, "."+domain)
}

func isValidHostname(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
				continue
			}
			return false
		}
	}
	return true
}

func truncateForError(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 64 {
		return s[:64]
	}
	return s
}

// normalizeOOBHost reduces a hostname, host:port or URL to a lowercase hostname, or "" when it is not one.
func normalizeOOBHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > maxOOBHostInput {
		return ""
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return ""
		}
		s = u.Hostname()
	} else {
		if i := strings.IndexAny(s, "/?#"); i >= 0 {
			s = s[:i]
		}
		if i := strings.LastIndexByte(s, '@'); i >= 0 {
			s = s[i+1:]
		}
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		}
	}
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if net.ParseIP(s) != nil || !isValidHostname(s) {
		return ""
	}
	return s
}

// Lookup reports whether host (a hostname, host:port or URL) belongs to the list and is not exempt.
// The most specific matching domain wins.
func (m *OOBMatcher) Lookup(host string) (OOBService, bool) {
	if m == nil {
		return OOBService{}, false
	}
	h := normalizeOOBHost(host)
	if h == "" {
		return OOBService{}, false
	}
	// Walk the host and its parent domains, most specific first. Exemptions take precedence.
	suffixes := make([]string, 0, strings.Count(h, ".")+1)
	for suffix := h; ; {
		suffixes = append(suffixes, suffix)
		dot := strings.IndexByte(suffix, '.')
		if dot < 0 {
			break
		}
		suffix = suffix[dot+1:]
	}
	for i, suffix := range suffixes {
		if m.exemptExact[suffix] || (i > 0 && m.exemptWild[suffix]) {
			return OOBService{}, false
		}
	}
	for i, suffix := range suffixes {
		ref, ok := m.exact[suffix]
		if !ok && i > 0 {
			ref, ok = m.wildcard[suffix]
		}
		if ok {
			svc := m.services[ref.service]
			return OOBService{Name: svc.Name, Kind: svc.Kind, Domains: append([]string(nil), svc.Domains...), Matched: ref.raw}, true
		}
	}
	return OOBService{}, false
}

// Version returns the version of the embedded list.
func (m *OOBMatcher) Version() string {
	if m == nil {
		return ""
	}
	return m.version
}

// Services returns a copy of the services the matcher knows, embedded entries first.
func (m *OOBMatcher) Services() []OOBService {
	if m == nil {
		return nil
	}
	out := make([]OOBService, 0, len(m.services))
	for _, svc := range m.services {
		svc.Domains = append([]string(nil), svc.Domains...)
		out = append(out, svc)
	}
	return out
}

// oobMatcherFor returns the matcher for opts: the cached default when opts carry no overrides.
func oobMatcherFor(opts RuleOptions) (*OOBMatcher, error) {
	if len(opts.OOBServices) == 0 && len(opts.OOBExempt) == 0 {
		return DefaultOOBMatcher()
	}
	return NewOOBMatcher(opts.OOBServices, opts.OOBExempt)
}
