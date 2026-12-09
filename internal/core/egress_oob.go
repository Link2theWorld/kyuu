package core

import (
	"fmt"
	"net"
	"strings"
)

// Limits on egress.oob_services; they match the egress matcher.
const (
	maxOOBExtraServices = 256
	maxOOBExtraDomains  = 2048
)

// oobServiceKinds lists the kinds an egress.oob_services.extra entry may use.
var oobServiceKinds = map[string]bool{"request_bin": true, "oast": true, "quick_tunnel": true, "dnslog": true}

// Validate checks egress.oob_services: every extra entry has a known kind and at least one domain,
// and every domain and exemption is a hostname with at least one dot, optionally prefixed with "*.".
func (c EgressOOBServicesConfig) Validate() error {
	if len(c.Extra) > maxOOBExtraServices {
		return fmt.Errorf("core: egress.oob_services.extra lists more than %d services", maxOOBExtraServices)
	}
	domains := 0
	for i, e := range c.Extra {
		if !oobServiceKinds[strings.ToLower(strings.TrimSpace(e.Kind))] {
			return fmt.Errorf("core: egress.oob_services.extra[%d]: kind %q must be request_bin, oast, quick_tunnel, or dnslog", i, truncateRunes(strings.TrimSpace(e.Kind), 64))
		}
		if len(e.Domains) == 0 {
			return fmt.Errorf("core: egress.oob_services.extra[%d]: no domains", i)
		}
		for _, d := range e.Domains {
			if err := validateOOBDomain(d); err != nil {
				return fmt.Errorf("core: egress.oob_services.extra[%d]: %w", i, err)
			}
		}
		domains += len(e.Domains)
	}
	if domains > maxOOBExtraDomains {
		return fmt.Errorf("core: egress.oob_services.extra lists more than %d domains", maxOOBExtraDomains)
	}
	for i, d := range c.Exempt {
		if err := validateOOBDomain(d); err != nil {
			return fmt.Errorf("core: egress.oob_services.exempt[%d]: %w", i, err)
		}
	}
	return nil
}

// validateOOBDomain accepts "example.com" or "*.example.com": a hostname with at least one dot.
func validateOOBDomain(raw string) error {
	p := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	p = strings.TrimPrefix(p, "*.")
	shown := truncateRunes(strings.TrimSpace(raw), 64)
	switch {
	case p == "" || strings.Contains(p, "*"):
		return fmt.Errorf("invalid domain %q", shown)
	case net.ParseIP(p) != nil:
		return fmt.Errorf("invalid domain %q: IP addresses are not supported", shown)
	case !strings.Contains(p, ".") || !validOOBHostname(p):
		return fmt.Errorf("invalid domain %q: use a registrable domain or a subdomain", shown)
	}
	return nil
}

func validOOBHostname(s string) bool {
	if len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return false
			}
		}
	}
	return true
}
