package core

import (
	"fmt"
	"strings"
	"time"
)

// Defaults and bounds of cloud.idps[].sign_in_logs.
const (
	DefaultIdPSignInLookback  = 24 * time.Hour
	MinIdPSignInLookback      = time.Hour
	MaxIdPSignInLookback      = 7 * 24 * time.Hour
	DefaultIdPSignInMaxEvents = 50_000
	MaxIdPSignInMaxEvents     = 200_000
	maxIdPSprayMedianGap      = time.Minute
)

// IdPSignInLogsConfig configures optional read-only sign-in and audit log collection for one Entra ID or
// Okta entry of cloud.idps. It is off by default. Every audit round reads the whole lookback again:
// 1,000 events per request, at most five Graph requests per 10 seconds.
//
//	cloud:
//	  idps:
//	    - provider: entra_id
//	      token_vault_ref: entra_ro
//	      sign_in_logs:
//	        enabled: true                # Entra ID: AuditLog.Read.All and a Microsoft Entra ID P1 license. Okta: okta.logs.read.
//	        lookback: 24h                # 1h to 168h
//	        max_events: 50000            # per log, up to 200000; older events beyond it are Not assessed
//	        service_principals_beta: true # Entra ID only: reads the Microsoft Graph beta endpoint
type IdPSignInLogsConfig struct {
	// Enabled reads sign-in logs, which are personal data. Cost: Entra ID needs the AuditLog.Read.All
	// permission and a Microsoft Entra ID P1 or P2 license; Okta needs the okta.logs.read scope, or an API
	// token whose administrator can read the System Log.
	Enabled bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	// Lookback is a duration from 1h to 168h (default 24h).
	Lookback string `json:"lookback,omitempty" yaml:"lookback,omitempty"`
	// MaxEvents bounds the events read from each log per audit round, newest first (default 50000, at most 200000).
	MaxEvents int `json:"max_events,omitempty" yaml:"max_events,omitempty"`
	// ServicePrincipalsBeta reads service principal sign-ins and remembers for 90 days which networks each
	// application signed in from. Cost: Microsoft Graph returns them only from the beta endpoint, which
	// Microsoft does not support for production use.
	ServicePrincipalsBeta bool                `json:"service_principals_beta,omitempty" yaml:"service_principals_beta,omitempty"`
	Thresholds            IdPSignInThresholds `json:"thresholds,omitzero" yaml:"thresholds,omitempty"`
}

// IdPSignInThresholds overrides detection thresholds; zero values keep the defaults. The defaults for
// spray_*, success_* and service_principals_per_source are the hunting thresholds ThreatDefence published
// for ARTEX activity (https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting).
type IdPSignInThresholds struct {
	SprayMinUsers           int    `json:"spray_min_users,omitempty" yaml:"spray_min_users,omitempty"`                         // default 20
	SprayMaxMedianGap       string `json:"spray_max_median_gap,omitempty" yaml:"spray_max_median_gap,omitempty"`               // default 2s
	SprayMinAttemptsPerHour int    `json:"spray_min_attempts_per_hour,omitempty" yaml:"spray_min_attempts_per_hour,omitempty"` // default 200
	// The two distributed_* defaults are KYUU's own: evidence spread over many addresses is weaker, so
	// more users are required than for one source.
	DistributedMinUsers        int `json:"distributed_min_users,omitempty" yaml:"distributed_min_users,omitempty"`                 // default 30
	DistributedMinSources      int `json:"distributed_min_sources,omitempty" yaml:"distributed_min_sources,omitempty"`             // default 10
	SuccessMinFailures         int `json:"success_min_failures,omitempty" yaml:"success_min_failures,omitempty"`                   // default 100
	SuccessMinUsers            int `json:"success_min_users,omitempty" yaml:"success_min_users,omitempty"`                         // default 20
	ServicePrincipalsPerSource int `json:"service_principals_per_source,omitempty" yaml:"service_principals_per_source,omitempty"` // default 3
}

// IdPSignInSettings is IdPSignInLogsConfig with defaults applied and durations parsed.
type IdPSignInSettings struct {
	Lookback                   time.Duration
	MaxEvents                  int
	ServicePrincipalsBeta      bool
	SprayMinUsers              int
	SprayMaxMedianGap          time.Duration
	SprayMinAttemptsPerHour    int
	DistributedMinUsers        int
	DistributedMinSources      int
	SuccessMinFailures         int
	SuccessMinUsers            int
	ServicePrincipalsPerSource int
}

// Resolve applies defaults and checks every bound. The error names the field below sign_in_logs.
func (c IdPSignInLogsConfig) Resolve() (IdPSignInSettings, error) {
	s := IdPSignInSettings{
		Lookback:              DefaultIdPSignInLookback,
		ServicePrincipalsBeta: c.ServicePrincipalsBeta,
		SprayMaxMedianGap:     2 * time.Second,
	}
	if raw := strings.TrimSpace(c.Lookback); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d < MinIdPSignInLookback || d > MaxIdPSignInLookback {
			return s, fmt.Errorf("lookback %q must be a duration from 1h to 168h", c.Lookback)
		}
		s.Lookback = d
	}
	if raw := strings.TrimSpace(c.Thresholds.SprayMaxMedianGap); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 || d > maxIdPSprayMedianGap {
			return s, fmt.Errorf("thresholds.spray_max_median_gap %q must be a duration above 0s and up to 1m", c.Thresholds.SprayMaxMedianGap)
		}
		s.SprayMaxMedianGap = d
	}
	const maxCount = 1_000_000
	for _, f := range []struct {
		name          string
		value         int
		def, min, max int
		dst           *int
	}{
		{"max_events", c.MaxEvents, DefaultIdPSignInMaxEvents, 1000, MaxIdPSignInMaxEvents, &s.MaxEvents},
		// Below five users a shared office address produces the same picture as a spray.
		{"thresholds.spray_min_users", c.Thresholds.SprayMinUsers, 20, 5, maxCount, &s.SprayMinUsers},
		{"thresholds.spray_min_attempts_per_hour", c.Thresholds.SprayMinAttemptsPerHour, 200, 10, maxCount, &s.SprayMinAttemptsPerHour},
		{"thresholds.distributed_min_users", c.Thresholds.DistributedMinUsers, 30, 5, maxCount, &s.DistributedMinUsers},
		{"thresholds.distributed_min_sources", c.Thresholds.DistributedMinSources, 10, 2, maxCount, &s.DistributedMinSources},
		{"thresholds.success_min_failures", c.Thresholds.SuccessMinFailures, 100, 10, maxCount, &s.SuccessMinFailures},
		{"thresholds.success_min_users", c.Thresholds.SuccessMinUsers, 20, 5, maxCount, &s.SuccessMinUsers},
		{"thresholds.service_principals_per_source", c.Thresholds.ServicePrincipalsPerSource, 3, 2, maxCount, &s.ServicePrincipalsPerSource},
	} {
		v := f.value
		if v == 0 {
			v = f.def
		}
		if v < f.min || v > f.max {
			return s, fmt.Errorf("%s %d must be from %d to %d", f.name, f.value, f.min, f.max)
		}
		*f.dst = v
	}
	return s, nil
}

// IdPAppInventoryConfig configures the optional read-only list of the applications of one Entra ID entry of
// cloud.idps: which company runs each one, what it may do in the tenant, and the keys that it has. It is off by
// default.
//
//	cloud:
//	  idps:
//	    - provider: entra_id
//	      token_vault_ref: entra_ro
//	      app_inventory:
//	        enabled: true # Application.Read.All
type IdPAppInventoryConfig struct {
	// Enabled reads the applications that have application permissions or keys. Of a key it reads the ID and the
	// dates, never the value. Cost: Entra ID needs the Application.Read.All permission, with which the token can
	// read every application of the tenant:
	// https://learn.microsoft.com/en-us/graph/permissions-reference#applicationreadall
	Enabled bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`
}

// validateSignInLogs checks sign_in_logs of one cloud.idps entry.
func (c IdPConfig) validateSignInLogs() error {
	provider := strings.ToLower(strings.TrimSpace(c.Provider))
	if c.SignInLogs.Enabled && provider == "google_workspace" {
		return fmt.Errorf("sign_in_logs.enabled is available for entra_id and okta only")
	}
	if c.SignInLogs.ServicePrincipalsBeta && provider != "entra_id" {
		return fmt.Errorf("sign_in_logs.service_principals_beta is available for entra_id only")
	}
	if _, err := c.SignInLogs.Resolve(); err != nil {
		return fmt.Errorf("sign_in_logs.%w", err)
	}
	return nil
}
