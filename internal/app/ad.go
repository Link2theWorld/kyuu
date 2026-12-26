package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/ad"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

// adDial opens a bound, search-only directory session. Tests replace it with an in-memory Searcher.
var adDial = func(ctx context.Context, d core.ADDomainConfig, password string) (ad.Session, ad.ConnInfo, error) {
	return ad.Dial(ctx, d, password)
}

// collectADFacts audits every configured AD domain (bind and search only). The first domain that
// cannot be reached, bound, or searched returns an error.
func collectADFacts(ctx context.Context, cfg *core.Config, vault *security.Vault, now func() time.Time) ([]core.Fact, error) {
	return collectADFactsRound(ctx, cfg, vault, now, nil)
}

// collectADFactsRound is collectADFacts for an audit round: with a non-nil round a domain that
// cannot be reached, bound, or searched is recorded and skipped. A bind password that cannot be
// read from the Vault still aborts.
func collectADFactsRound(ctx context.Context, cfg *core.Config, vault *security.Vault, now func() time.Time, round *auditRound) ([]core.Fact, error) {
	if cfg == nil || !cfg.AD.Enabled() {
		return nil, nil
	}
	var out []core.Fact
	for _, d := range cfg.AD.Domains {
		id := strings.TrimSpace(d.ID)
		password, err := adPassword(vault, d)
		if err != nil {
			return nil, fmt.Errorf("app: ad domain %s: %w", id, err)
		}
		facts, err := collectADDomain(ctx, d, password, now)
		if err != nil {
			if round == nil {
				return nil, fmt.Errorf("app: ad domain %s: %w", id, err)
			}
			src := sourceRef{kind: core.SourceKindAD, id: id, collector: ad.CollectorID, key: d.TargetID()}
			if err := round.fail(ctx, src, err); err != nil {
				return nil, err
			}
			continue
		}
		round.ok(d.TargetID())
		out = append(out, facts...)
	}
	return out, nil
}

func collectADDomain(ctx context.Context, d core.ADDomainConfig, password string, now func() time.Time) ([]core.Fact, error) {
	sess, _, err := adDial(ctx, d, password)
	if err != nil {
		return nil, err
	}
	defer sess.Close()
	col := &ad.Collector{Domain: d, Searcher: sess, Now: now}
	return col.Collect(ctx)
}

func adPassword(vault *security.Vault, d core.ADDomainConfig) (string, error) {
	ref := strings.TrimSpace(d.PasswordVaultRef)
	if ref == "" {
		return "", errors.New("password_vault_ref is required")
	}
	if vault == nil {
		return "", errors.New("vault is not open")
	}
	password, err := vault.Get(ref)
	if err != nil {
		return "", fmt.Errorf("vault key %q: %w", ref, err)
	}
	if password == "" {
		return "", fmt.Errorf("vault key %q is empty", ref)
	}
	return password, nil
}

// ADCheckOptions selects the domains for kyuu ad check.
type ADCheckOptions struct {
	DomainID string
}

// ADCheckResult is the connectivity and bind outcome for one domain. It holds no directory data.
type ADCheckResult struct {
	DomainID   string `json:"domain_id"`
	Endpoint   string `json:"endpoint"`
	TLSMode    string `json:"tls_mode"`
	TLSVersion string `json:"tls_version,omitempty"`
	Verified   bool   `json:"certificate_verified"`
	Bound      bool   `json:"bound"`
	Stage      string `json:"failed_stage,omitempty"`
	Error      string `json:"error,omitempty"`
}

// RunADCheck connects to each configured domain and performs the bind only. It reads no directory
// objects and prints no directory attributes. When a domain fails, it returns every result with a
// *PartialAuditError.
func RunADCheck(ctx context.Context, g GlobalOptions, opts ADCheckOptions) ([]ADCheckResult, error) {
	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		return nil, err
	}
	effCfg := *cfg
	effCfg.ApplyDefaults()
	if err := effCfg.Validate(); err != nil {
		return nil, err
	}
	if !effCfg.AD.Enabled() {
		return nil, errors.New("app: no ad.domains configured")
	}
	domains := effCfg.AD.Domains
	if id := strings.TrimSpace(opts.DomainID); id != "" {
		d, ok := effCfg.AD.Domain(id)
		if !ok {
			return nil, fmt.Errorf("app: ad domain %q is not configured", id)
		}
		domains = []core.ADDomainConfig{d}
	}
	vault, err := OpenVaultIfNeeded(g, &effCfg, false)
	if err != nil {
		return nil, err
	}
	results := make([]ADCheckResult, 0, len(domains))
	partial := &PartialAuditError{Task: "ad check"}
	for _, d := range domains {
		r := checkADDomain(ctx, d, vault)
		if !r.Bound {
			partial.Failed = append(partial.Failed, core.NewSourceFailure(core.SourceKindAD, r.DomainID, ad.CollectorID, errors.New(r.Stage+": "+r.Error)))
		}
		results = append(results, r)
	}
	renderADCheck(g.stdout(), results)
	if len(partial.Failed) > 0 {
		return results, partial
	}
	return results, nil
}

func checkADDomain(ctx context.Context, d core.ADDomainConfig, vault *security.Vault) ADCheckResult {
	r := ADCheckResult{DomainID: strings.TrimSpace(d.ID), Endpoint: adEndpoint(d), TLSMode: d.TLSMode()}
	password, err := adPassword(vault, d)
	if err != nil {
		r.Stage = ad.StageConfig
		r.Error = core.SanitizeUntrustedText(err.Error(), 300)
		return r
	}
	sess, info, err := adDial(ctx, d, password)
	if err != nil {
		r.Stage = ad.StageConnect
		r.Error = core.SanitizeUntrustedText(err.Error(), 300)
		var se *ad.StageError
		if errors.As(err, &se) {
			r.Stage = se.Stage
			r.Error = se.Detail()
		}
		return r
	}
	_ = sess.Close()
	r.Bound = true
	r.TLSMode = info.TLSMode
	r.TLSVersion = info.TLSVersion
	r.Verified = info.Verified
	return r
}

// adEndpoint returns host:port from the configured URL.
func adEndpoint(d core.ADDomainConfig) string {
	u, err := url.Parse(strings.TrimSpace(d.LDAPURL))
	if err != nil || u.Hostname() == "" {
		return "?"
	}
	port := u.Port()
	if port == "" {
		port = "389"
		if strings.EqualFold(u.Scheme, "ldaps") {
			port = "636"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}

func renderADCheck(w io.Writer, results []ADCheckResult) {
	_, _ = fmt.Fprintln(w, "AD check · connect and bind only")
	for _, r := range results {
		if !r.Bound {
			_, _ = fmt.Fprintf(w, "  %-16s %-28s %-9s failed at %s: %s\n", r.DomainID, r.Endpoint, r.TLSMode, r.Stage, core.SanitizeUntrustedText(r.Error, 300))
			continue
		}
		tls := r.TLSMode
		if r.TLSVersion != "" {
			tls += " " + r.TLSVersion
		}
		cert := "certificate verified"
		switch {
		case r.TLSMode == "plaintext":
			cert = "no TLS"
		case !r.Verified:
			cert = "certificate not verified"
		}
		_, _ = fmt.Fprintf(w, "  %-16s %-28s %s · %s · bind ok\n", r.DomainID, r.Endpoint, tls, cert)
	}
}
