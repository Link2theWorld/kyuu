package egress

import (
	"bytes"
	_ "embed"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// ModelAPICategory is the endpoint class of hosted model APIs.
const ModelAPICategory = "model_api"

//go:embed data/model_apis.yaml
var embeddedModelAPIs []byte

// ModelAPI is one provider entry of the model_api list.
type ModelAPI struct {
	Name         string   `yaml:"name" json:"name"`
	Domains      []string `yaml:"domains" json:"domains,omitempty"`
	HostPatterns []string `yaml:"host_patterns" json:"host_patterns,omitempty"`
	Prefixes     []string `yaml:"prefixes" json:"prefixes,omitempty"`
	// Matched is the domain, pattern or prefix that matched in a lookup.
	Matched string `yaml:"-" json:"matched,omitempty"`
}

type modelAPIListFile struct {
	Version   string     `yaml:"version"`
	Category  string     `yaml:"category"`
	Providers []ModelAPI `yaml:"providers"`
}

type modelAPIPrefix struct {
	prefix   netip.Prefix
	provider int
}

type modelAPIPattern struct {
	re       *regexp.Regexp
	provider int
}

// ModelAPIMatcher identifies hosted model APIs by destination name, or by address for the providers
// that publish a fixed range.
type ModelAPIMatcher struct {
	version   string
	providers []ModelAPI
	domains   map[string]int
	patterns  []modelAPIPattern
	prefixes  []modelAPIPrefix
}

var (
	defaultModelAPIOnce    sync.Once
	defaultModelAPIMatcher *ModelAPIMatcher
	defaultModelAPIErr     error
)

// DefaultModelAPIMatcher returns the matcher for the embedded model_api list.
func DefaultModelAPIMatcher() (*ModelAPIMatcher, error) {
	defaultModelAPIOnce.Do(func() {
		var list modelAPIListFile
		dec := yaml.NewDecoder(bytes.NewReader(embeddedModelAPIs))
		dec.KnownFields(true)
		if err := dec.Decode(&list); err != nil {
			defaultModelAPIErr = fmt.Errorf("egress: parse model api list: %w", err)
			return
		}
		if strings.TrimSpace(list.Version) == "" || list.Category != ModelAPICategory {
			defaultModelAPIErr = fmt.Errorf("egress: model api list needs a version and category %q", ModelAPICategory)
			return
		}
		defaultModelAPIMatcher, defaultModelAPIErr = NewModelAPIMatcher(list.Version, list.Providers)
	})
	return defaultModelAPIMatcher, defaultModelAPIErr
}

// NewModelAPIMatcher builds a matcher from provider entries.
func NewModelAPIMatcher(version string, providers []ModelAPI) (*ModelAPIMatcher, error) {
	m := &ModelAPIMatcher{version: version, domains: make(map[string]int)}
	for i, p := range providers {
		if strings.TrimSpace(p.Name) == "" || len(p.Domains)+len(p.HostPatterns)+len(p.Prefixes) == 0 {
			return nil, fmt.Errorf("egress: model api entry %d: missing name or endpoints", i)
		}
		for _, raw := range p.Domains {
			d, wild, err := parseOOBPattern(raw)
			if err != nil || wild {
				return nil, fmt.Errorf("egress: model api %q: invalid domain %q", p.Name, raw)
			}
			if _, dup := m.domains[d]; dup {
				return nil, fmt.Errorf("egress: model api domain %q is listed twice", raw)
			}
			m.domains[d] = i
		}
		for _, raw := range p.HostPatterns {
			re, err := regexp.Compile(raw)
			if err != nil {
				return nil, fmt.Errorf("egress: model api %q: %w", p.Name, err)
			}
			m.patterns = append(m.patterns, modelAPIPattern{re: re, provider: i})
		}
		for _, raw := range p.Prefixes {
			pfx, err := netip.ParsePrefix(raw)
			if err != nil {
				return nil, fmt.Errorf("egress: model api %q: %w", p.Name, err)
			}
			m.prefixes = append(m.prefixes, modelAPIPrefix{prefix: pfx.Masked(), provider: i})
		}
		m.providers = append(m.providers, p)
	}
	return m, nil
}

// Version returns the list version.
func (m *ModelAPIMatcher) Version() string { return m.version }

// Lookup matches a hostname, host:port or URL.
func (m *ModelAPIMatcher) Lookup(host string) (ModelAPI, bool) {
	h := normalizeOOBHost(host)
	if m == nil || h == "" {
		return ModelAPI{}, false
	}
	for d := h; strings.Contains(d, "."); {
		if i, ok := m.domains[d]; ok {
			p := m.providers[i]
			p.Matched = d
			return p, true
		}
		_, rest, ok := strings.Cut(d, ".")
		if !ok {
			break
		}
		d = rest
	}
	for _, pat := range m.patterns {
		if pat.re.MatchString(h) {
			p := m.providers[pat.provider]
			p.Matched = pat.re.String()
			return p, true
		}
	}
	return ModelAPI{}, false
}

// LookupAddr matches an address against the ranges that providers publish as fixed.
func (m *ModelAPIMatcher) LookupAddr(ip string) (ModelAPI, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if m == nil || err != nil {
		return ModelAPI{}, false
	}
	addr = addr.Unmap()
	for _, pfx := range m.prefixes {
		if pfx.prefix.Contains(addr) {
			p := m.providers[pfx.provider]
			p.Matched = pfx.prefix.String()
			return p, true
		}
	}
	return ModelAPI{}, false
}

// LookupModelAPI reports whether host (a hostname, host:port or URL) is a hosted model API.
func LookupModelAPI(host string) (ModelAPI, bool) {
	m, err := DefaultModelAPIMatcher()
	if err != nil {
		return ModelAPI{}, false
	}
	return m.Lookup(host)
}
