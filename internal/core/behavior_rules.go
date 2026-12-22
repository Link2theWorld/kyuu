package core

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Values of cloudflare.waf.behavior_rules.match_on. The first line of each comment states its cost.
const (
	// BehaviorMatchPathAndClient can challenge real visitors who request the same path with the same client identifier.
	BehaviorMatchPathAndClient = "path_and_client"
	// BehaviorMatchJA4 needs a Cloudflare Enterprise plan with Bot Management, and every client with the same TLS stack shares the value.
	BehaviorMatchJA4 = "ja4"
	// BehaviorMatchASN affects every visitor from that network who sends the same path or client identifier.
	BehaviorMatchASN = "asn"
)

const (
	// DefaultBehaviorRulesMaxActive leaves room on a Cloudflare Free zone, which allows 5 custom rules in total.
	// https://developers.cloudflare.com/waf/custom-rules/
	DefaultBehaviorRulesMaxActive = 3
	// MaxBehaviorRulesMaxActive equals the custom rule allowance of a Pro zone.
	MaxBehaviorRulesMaxActive = 20
)

// CloudflareBehaviorRules configures WAF rules keyed on request behavior instead of a source address (default off).
type CloudflareBehaviorRules struct {
	// Enabled turns behavior rules on. match_on is required when it is true.
	Enabled bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	// MatchOn lists one or more of:
	//   path_and_client  can challenge real visitors who share the path and client pattern
	//   ja4              needs a Cloudflare Enterprise plan with Bot Management; every client with the same TLS stack shares the value
	//   asn              affects every visitor from that network who shares the path or client pattern
	MatchOn []string `json:"match_on,omitempty" yaml:"match_on,omitempty"`
	// Action is managed_challenge (used when unset), js_challenge or block. ja4 and asn rules are never stronger than a challenge.
	Action string `json:"action,omitempty" yaml:"action,omitempty"`
	// TTL is the rule lifetime, at most auto_defense.max_ttl. auto_defense.default_ttl is used when unset.
	TTL string `json:"ttl,omitempty" yaml:"ttl,omitempty"`
	// MaxActive limits active and pending behavior rules (3 when unset, at most 20). Each one uses a custom rule of the zone's plan.
	MaxActive int `json:"max_active,omitempty" yaml:"max_active,omitempty"`
}

// EffectiveMatchOn returns the normalized, de-duplicated match_on list.
func (b CloudflareBehaviorRules) EffectiveMatchOn() ([]string, error) {
	seen := make(map[string]bool, len(b.MatchOn))
	var out []string
	for i, raw := range b.MatchOn {
		v := strings.ToLower(strings.TrimSpace(raw))
		switch v {
		case BehaviorMatchPathAndClient, BehaviorMatchJA4, BehaviorMatchASN:
		default:
			return nil, fmt.Errorf("core: cloudflare.waf.behavior_rules.match_on[%d] %q must be path_and_client, ja4, or asn", i, SanitizeUntrustedText(raw, 40))
		}
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out, nil
}

// EffectiveAction returns the configured action, or managed_challenge when unset.
func (b CloudflareBehaviorRules) EffectiveAction() (string, error) {
	switch v := strings.ToLower(strings.TrimSpace(b.Action)); v {
	case "":
		return "managed_challenge", nil
	case "managed_challenge", "js_challenge", "block":
		return v, nil
	default:
		return "", fmt.Errorf("core: cloudflare.waf.behavior_rules.action %q must be managed_challenge, js_challenge, or block", SanitizeUntrustedText(b.Action, 40))
	}
}

// EffectiveTTL returns the rule lifetime bounded by auto_defense.max_ttl.
func (b CloudflareBehaviorRules) EffectiveTTL(ad AutoDefenseConfig) (time.Duration, error) {
	defTTL, maxTTL, err := ad.EffectiveTTLs()
	if err != nil {
		return 0, err
	}
	raw := strings.TrimSpace(b.TTL)
	if raw == "" {
		return defTTL, nil
	}
	d, err := ParseEnforcementDuration(raw)
	if err != nil || d <= 0 || d > maxTTL {
		return 0, fmt.Errorf("core: cloudflare.waf.behavior_rules.ttl %q must be a positive duration of at most %s (auto_defense.max_ttl)", SanitizeUntrustedText(raw, 40), maxTTL)
	}
	return d, nil
}

// EffectiveMaxActive returns the limit on active and pending behavior rules.
func (b CloudflareBehaviorRules) EffectiveMaxActive() (int, error) {
	if b.MaxActive == 0 {
		return DefaultBehaviorRulesMaxActive, nil
	}
	if b.MaxActive < 1 || b.MaxActive > MaxBehaviorRulesMaxActive {
		return 0, fmt.Errorf("core: cloudflare.waf.behavior_rules.max_active must be 1..%d, got %d", MaxBehaviorRulesMaxActive, b.MaxActive)
	}
	return b.MaxActive, nil
}

// Validate checks behavior rule settings. match_on has no default and must be chosen when enabled.
func (b CloudflareBehaviorRules) Validate(ad AutoDefenseConfig) error {
	matchOn, err := b.EffectiveMatchOn()
	if err != nil {
		return err
	}
	action, err := b.EffectiveAction()
	if err != nil {
		return err
	}
	if strings.TrimSpace(b.TTL) != "" {
		if _, err := b.EffectiveTTL(ad); err != nil {
			return err
		}
	}
	if _, err := b.EffectiveMaxActive(); err != nil {
		return err
	}
	if !b.Enabled {
		return nil
	}
	if len(matchOn) == 0 {
		return errors.New("core: cloudflare.waf.behavior_rules.match_on is required when behavior_rules.enabled is true (path_and_client, ja4, asn)")
	}
	if action == "block" {
		for _, m := range matchOn {
			if m == BehaviorMatchPathAndClient {
				return nil
			}
		}
		return errors.New("core: cloudflare.waf.behavior_rules.action block requires path_and_client in cloudflare.waf.behavior_rules.match_on; ja4 and asn rules are at most a challenge")
	}
	return nil
}
