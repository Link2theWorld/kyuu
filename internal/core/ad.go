package core

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// Active Directory audit defaults and bounds.
const (
	DefaultADTimeout  = 30 * time.Second
	DefaultADPageSize = 500
	MinADTimeout      = time.Second
	MaxADTimeout      = 10 * time.Minute
	MaxADPageSize     = 1000
)

var adDomainIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ADConfig configures the optional read-only Active Directory audit over LDAP.
type ADConfig struct {
	Domains []ADDomainConfig `json:"domains,omitempty" yaml:"domains,omitempty"`
}

// ADDomainConfig describes one Active Directory domain. KYUU only binds and searches.
//
// LDAPURL is ldaps://host[:port], or ldap://host[:port] with StartTLS. Plain ldap:// without
// StartTLS requires AllowPlaintext. BindDN accepts a DN, a UPN (user@example.com), or
// DOMAIN\user. The bind password is read from the encrypted Vault key PasswordVaultRef.
type ADDomainConfig struct {
	ID               string `json:"id" yaml:"id"`
	LDAPURL          string `json:"ldap_url" yaml:"ldap_url"`
	StartTLS         bool   `json:"start_tls,omitempty" yaml:"start_tls,omitempty"`
	AllowPlaintext   bool   `json:"allow_plaintext,omitempty" yaml:"allow_plaintext,omitempty"`
	BaseDN           string `json:"base_dn" yaml:"base_dn"`
	BindDN           string `json:"bind_dn" yaml:"bind_dn"`
	PasswordVaultRef string `json:"password_vault_ref" yaml:"password_vault_ref"`
	CACertPath       string `json:"ca_cert_path,omitempty" yaml:"ca_cert_path,omitempty"`
	Timeout          string `json:"timeout,omitempty" yaml:"timeout,omitempty"`
	PageSize         int    `json:"page_size,omitempty" yaml:"page_size,omitempty"`
}

// Enabled reports whether at least one domain is configured.
func (c ADConfig) Enabled() bool { return len(c.Domains) > 0 }

// HasVaultRefs reports whether any domain reads its bind password from the Vault.
func (c ADConfig) HasVaultRefs() bool {
	for _, d := range c.Domains {
		if strings.TrimSpace(d.PasswordVaultRef) != "" {
			return true
		}
	}
	return false
}

// Domain returns the configured domain with the given ID.
func (c ADConfig) Domain(id string) (ADDomainConfig, bool) {
	want := strings.TrimSpace(id)
	for _, d := range c.Domains {
		if strings.TrimSpace(d.ID) == want {
			return d, true
		}
	}
	return ADDomainConfig{}, false
}

// TargetID returns the synthetic target ID used for facts and findings of this domain.
func (d ADDomainConfig) TargetID() string { return "ad:" + strings.TrimSpace(d.ID) }

// EffectiveTimeout returns the per-operation network timeout.
func (d ADDomainConfig) EffectiveTimeout() time.Duration {
	if v, err := time.ParseDuration(strings.TrimSpace(d.Timeout)); err == nil && v >= MinADTimeout && v <= MaxADTimeout {
		return v
	}
	return DefaultADTimeout
}

// EffectivePageSize returns the LDAP paged-results page size.
func (d ADDomainConfig) EffectivePageSize() int {
	if d.PageSize > 0 && d.PageSize <= MaxADPageSize {
		return d.PageSize
	}
	return DefaultADPageSize
}

// TLSMode returns "ldaps", "starttls", or "plaintext".
func (d ADDomainConfig) TLSMode() string {
	u, err := url.Parse(strings.TrimSpace(d.LDAPURL))
	if err == nil && strings.EqualFold(u.Scheme, "ldaps") {
		return "ldaps"
	}
	if d.StartTLS {
		return "starttls"
	}
	return "plaintext"
}

// Validate checks every configured domain.
func (c ADConfig) Validate() error {
	seen := make(map[string]bool, len(c.Domains))
	for i, d := range c.Domains {
		if err := d.validate(); err != nil {
			return fmt.Errorf("core: ad.domains[%d]: %w", i, err)
		}
		key := strings.ToLower(strings.TrimSpace(d.ID))
		if seen[key] {
			return fmt.Errorf("core: ad.domains[%d]: duplicate id %q", i, d.ID)
		}
		seen[key] = true
	}
	return nil
}

func (d ADDomainConfig) validate() error {
	id := strings.TrimSpace(d.ID)
	if id == "" {
		return fmt.Errorf("id is required")
	}
	if !adDomainIDPattern.MatchString(id) {
		return fmt.Errorf("id %q must use letters, digits, '.', '_' or '-' (max 64)", id)
	}
	if err := validateADLDAPURL(d); err != nil {
		return err
	}
	base := strings.TrimSpace(d.BaseDN)
	if base == "" {
		return fmt.Errorf("base_dn is required")
	}
	if len(base) > 1024 || hasADControlChars(base) {
		return fmt.Errorf("base_dn is invalid")
	}
	if !strings.Contains(strings.ToLower(base), "dc=") {
		return fmt.Errorf("base_dn must include the domain DC= components")
	}
	bind := strings.TrimSpace(d.BindDN)
	if bind == "" {
		return fmt.Errorf("bind_dn is required")
	}
	if len(bind) > 512 || hasADControlChars(bind) {
		return fmt.Errorf("bind_dn is invalid")
	}
	ref := strings.TrimSpace(d.PasswordVaultRef)
	if ref == "" {
		return fmt.Errorf("password_vault_ref is required")
	}
	if looksLikeInlineSecret(ref) {
		return fmt.Errorf("password_vault_ref must be a vault key name, not a plaintext secret")
	}
	if hasADControlChars(d.CACertPath) {
		return fmt.Errorf("ca_cert_path is invalid")
	}
	if t := strings.TrimSpace(d.Timeout); t != "" {
		v, err := time.ParseDuration(t)
		if err != nil {
			return fmt.Errorf("timeout %q is not a duration", t)
		}
		if v < MinADTimeout || v > MaxADTimeout {
			return fmt.Errorf("timeout must be between %s and %s", MinADTimeout, MaxADTimeout)
		}
	}
	if d.PageSize < 0 || d.PageSize > MaxADPageSize {
		return fmt.Errorf("page_size must be between 1 and %d", MaxADPageSize)
	}
	return nil
}

func validateADLDAPURL(d ADDomainConfig) error {
	raw := strings.TrimSpace(d.LDAPURL)
	if raw == "" {
		return fmt.Errorf("ldap_url is required")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("ldap_url must look like ldaps://dc01.example.com")
	}
	if u.User != nil {
		return fmt.Errorf("ldap_url must not contain credentials")
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("ldap_url must not contain a path or query")
	}
	switch strings.ToLower(u.Scheme) {
	case "ldaps":
		if d.StartTLS {
			return fmt.Errorf("start_tls applies only to ldap:// URLs")
		}
	case "ldap":
		if !d.StartTLS && !d.AllowPlaintext {
			return fmt.Errorf("ldap:// needs start_tls: true (or allow_plaintext: true)")
		}
	default:
		return fmt.Errorf("ldap_url scheme must be ldaps or ldap")
	}
	return nil
}

func hasADControlChars(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return true
		}
	}
	return false
}
