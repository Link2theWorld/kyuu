package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/toolbridge"
	"github.com/Link2theWorld/kyuu/internal/wording"
)

const (
	edgeToolMaxItems = 10
	edgeToolMaxTTL   = cloudflare.DefaultWAFTTL
)

type edgeToolsOptions struct {
	Actor    string // who blocks
	Approver string // who turns on Under Attack, one of cloudflare.waf.allowed_approvers
	Now      func() time.Time
	// Named says whether the person named the address. Another one is not blocked without a question. nil: all are.
	Named func(address string) bool
	// Done hears of every block, also of one that waits for the person.
	Done func(core.EnforcementRecord)
	Lang string // of the person
}

// edgeTools returns the agent tools for Cloudflare. Callers check core.JudgeAgentAct against Tool.Act before Run.
// redactor has to be the one that the caller uses for this agent.
func edgeTools(
	cfg *core.Config,
	st *store.Store,
	enforcer *containment.Enforcer,
	wafGate *cloudflare.WAFApprovalGate,
	redactor *llm.Redactor,
	opts edgeToolsOptions,
) []toolbridge.Tool {
	if cfg != nil && !cfg.Cloudflare.Enabled {
		return nil
	}
	if redactor == nil {
		redactor = llm.NewRedactor()
	}
	nowFn := func() time.Time { return opts.Now().UTC() }

	var tools []toolbridge.Tool
	if st != nil {
		tools = append(tools,
			cloudflareAttacksTool(cfg, st, redactor, nowFn),
			cloudflareSettingsTool(st, redactor),
		)
	}
	if enforcer != nil {
		tools = append(tools, cloudflareBlockTool(cfg, enforcer, redactor, opts))
	}
	if cfg != nil && cfg.Cloudflare.WAF.Enabled && cfg.Cloudflare.WAF.UnderAttack.Enabled && wafGate != nil {
		tools = append(tools, cloudflareUnderAttackTool(cfg, st, wafGate, cmp.Or(opts.Approver, opts.Actor), opts.Lang, nowFn))
	}
	return tools
}

func cloudflareAttacksTool(cfg *core.Config, st *store.Store, redactor *llm.Redactor, nowFn func() time.Time) toolbridge.Tool {
	return toolbridge.Tool{
		Name:        "cloudflare_attacks",
		Act:         core.ActLook,
		Description: "Read Cloudflare attack aggregates for a zone and period: counts by action, top paths, top countries and top redacted sources.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"zone":   map[string]any{"type": "string", "description": "Zone ID or domain name; omit for all connected zones."},
				"period": map[string]any{"type": "string", "enum": []string{"1h", "24h", "7d"}, "description": "Time window (default 24h)."},
			},
		},
		Run: func(ctx context.Context, args map[string]any) (any, error) {
			periodStr := toolWord(args, "period")
			if periodStr == "" {
				periodStr = "24h"
			}
			dur, err := parseFlexibleDuration(periodStr)
			if err != nil || dur <= 0 || dur > edgeToolMaxTTL {
				return nil, fmt.Errorf("invalid period %q (use 1h, 24h or 7d)", core.SanitizeUntrustedText(periodStr, 24))
			}

			zoneFilter := strings.TrimSpace(redactor.Restore(toolWord(args, "zone")))
			stored, err := st.ListCloudflareZones(ctx)
			if err != nil {
				return nil, err
			}
			zones := filterEdgeZones(cfg, stored, zoneFilter)
			if zoneFilter != "" && len(zones) == 0 {
				return nil, fmt.Errorf("unknown Cloudflare zone %q", core.SanitizeUntrustedText(toolWord(args, "zone"), 64))
			}

			now := nowFn()
			since := now.Add(-dur)
			type pathCount struct {
				Path  string `json:"path"`
				Count int    `json:"count"`
			}
			type sourceCount struct {
				Address string `json:"address"`
				Count   int    `json:"count"`
			}
			type countryCount struct {
				Country string `json:"country"`
				Count   int    `json:"count"`
			}
			type zoneReport struct {
				ZoneID     string         `json:"zone_id"`
				ZoneName   string         `json:"zone_name"`
				Plan       string         `json:"plan,omitempty"`
				Stopped    int            `json:"stopped"`
				Blocked    int            `json:"blocked"`
				Challenged int            `json:"challenged"`
				Logged     int            `json:"logged"`
				Capped     bool           `json:"capped,omitempty"`
				ByAction   map[string]int `json:"by_action"`
				TopPaths   []pathCount    `json:"top_paths"`
				TopSources []sourceCount  `json:"top_sources"`
				Countries  []countryCount `json:"top_countries"`
				ReadAt     string         `json:"read_at,omitempty"`
				Why        string         `json:"why,omitempty"`
			}

			reports := make([]zoneReport, 0, len(zones))
			for _, z := range zones {
				sum, err := st.CloudflareEdgeSummary(ctx, z.ZoneID, since, now)
				if err != nil {
					return nil, err
				}
				paths := make([]pathCount, 0, min(len(sum.Paths), edgeToolMaxItems))
				for _, p := range sum.Paths[:min(len(sum.Paths), edgeToolMaxItems)] {
					paths = append(paths, pathCount{
						Path:  redactor.RedactText(llm.SanitizeAttackerPayload(p.Key, 120)),
						Count: p.Count,
					})
				}
				sources := make([]sourceCount, 0, min(len(sum.Sources), edgeToolMaxItems))
				for _, s := range sum.Sources[:min(len(sum.Sources), edgeToolMaxItems)] {
					sources = append(sources, sourceCount{
						Address: redactor.RedactIP(s.Key),
						Count:   s.Count,
					})
				}
				countries := make([]countryCount, 0, min(len(sum.Countries), edgeToolMaxItems))
				for _, c := range sum.Countries[:min(len(sum.Countries), edgeToolMaxItems)] {
					countries = append(countries, countryCount{Country: c.Key, Count: c.Count})
				}
				name := z.ZoneName
				if name != "" && name != z.ZoneID {
					name = redactor.RedactDomain(name)
				} else {
					name = core.SanitizeUntrustedText(z.ZoneID, 64)
				}
				rep := zoneReport{
					ZoneID:     core.SanitizeUntrustedText(z.ZoneID, 64),
					ZoneName:   name,
					Plan:       core.SanitizeUntrustedText(z.Plan, 48),
					Stopped:    sum.Stopped,
					Blocked:    sum.Blocked,
					Challenged: sum.Challenged,
					Logged:     sum.Logged,
					Capped:     sum.Capped,
					ByAction:   sum.Actions,
					TopPaths:   paths,
					TopSources: sources,
					Countries:  countries,
					Why:        core.SanitizeUntrustedText(z.LastWhy, 32),
				}
				if !z.LastReadAt.IsZero() {
					rep.ReadAt = z.LastReadAt.UTC().Format(time.RFC3339)
				}
				reports = append(reports, rep)
			}
			return map[string]any{"period": periodStr, "zones": reports}, nil
		},
	}
}

func cloudflareSettingsTool(st *store.Store, redactor *llm.Redactor) toolbridge.Tool {
	return toolbridge.Tool{
		Name:        "cloudflare_settings",
		Act:         core.ActLook,
		Description: "Inspect stored Cloudflare zone security settings and report weak configurations or unproxied origin DNS records.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"zone": map[string]any{"type": "string", "description": "Zone ID or domain name; omit for all zones."},
			},
		},
		Run: func(ctx context.Context, args map[string]any) (any, error) {
			zoneFilter := strings.TrimSpace(redactor.Restore(toolWord(args, "zone")))
			secFacts, err := st.ListFacts(ctx, "", cloudflare.FactCloudflareZoneSecurity)
			if err != nil {
				return nil, err
			}
			dnsFacts, err := st.ListFacts(ctx, "", cloudflare.FactCloudflareDNSRecord)
			if err != nil {
				return nil, err
			}

			exposedByZone := make(map[string][]string)
			for _, f := range dnsFacts {
				exposed, _ := f.Data["origin_ip_exposed"].(bool)
				if !exposed {
					continue
				}
				zid := strings.TrimSpace(edgeFactString(f, "zone_id"))
				recName := strings.TrimSpace(edgeFactString(f, "name"))
				if zid == "" || recName == "" {
					continue
				}
				if !slices.Contains(exposedByZone[zid], recName) {
					exposedByZone[zid] = append(exposedByZone[zid], recName)
				}
			}

			type zoneSettingsReport struct {
				ZoneID           string   `json:"zone_id"`
				ZoneName         string   `json:"zone_name"`
				Plan             string   `json:"plan,omitempty"`
				SSLMode          string   `json:"ssl_mode"`
				AlwaysUseHTTPS   *bool    `json:"always_use_https,omitempty"`
				SecurityLevel    string   `json:"security_level"`
				WAFEnabled       *bool    `json:"waf_enabled,omitempty"`
				ManagedRulesetOn *bool    `json:"managed_ruleset_enabled,omitempty"`
				ExposedRecords   []string `json:"exposed_origin_records,omitempty"`
				Weaknesses       []string `json:"weaknesses"`
			}

			var out []zoneSettingsReport
			for _, f := range secFacts {
				zid := strings.TrimSpace(edgeFactString(f, "zone_id"))
				zname := strings.TrimSpace(edgeFactString(f, "zone_name"))
				if zoneFilter != "" && !strings.EqualFold(zid, zoneFilter) && !strings.EqualFold(zname, zoneFilter) {
					continue
				}
				sslMode := strings.ToLower(strings.TrimSpace(edgeFactString(f, "ssl_mode")))
				// nil: the token could not read it.
				setting := func(key string) *bool {
					if on, ok := f.Data[key].(bool); ok {
						return &on
					}
					return nil
				}
				alwaysHTTPS := setting("always_use_https")
				secLevel := strings.ToLower(strings.TrimSpace(edgeFactString(f, "security_level")))
				wafEnabled := setting("waf_enabled")
				managedOn := setting("managed_ruleset_enabled")
				plan := core.SanitizeUntrustedText(edgeFactString(f, "zone_plan"), 48)

				weak := []string{}
				switch sslMode {
				case "strict":
				case "", "unknown":
					weak = append(weak, "ssl_mode is unknown")
				default:
					weak = append(weak, "ssl_mode is "+core.SanitizeUntrustedText(sslMode, 24)+" (not strict)")
				}
				if alwaysHTTPS == nil {
					weak = append(weak, "always_use_https is unknown")
				} else if !*alwaysHTTPS {
					weak = append(weak, "always_use_https is off")
				}
				if secLevel == "off" || secLevel == "essentially_off" {
					weak = append(weak, "security_level is "+secLevel)
				}
				if wafEnabled == nil {
					weak = append(weak, "waf is unknown")
				} else if !*wafEnabled {
					weak = append(weak, "waf is disabled")
				} else if managedOn != nil && !*managedOn {
					weak = append(weak, "managed WAF ruleset is off")
				}

				rawExposed := exposedByZone[zid]
				redactedExposed := make([]string, 0, min(len(rawExposed), edgeToolMaxItems))
				for _, rec := range rawExposed[:min(len(rawExposed), edgeToolMaxItems)] {
					redactedExposed = append(redactedExposed, redactor.RedactDomain(core.SanitizeUntrustedText(rec, 120)))
				}
				if len(rawExposed) > 0 {
					weak = append(weak, fmt.Sprintf("%d unproxied DNS record(s) expose origin IP", len(rawExposed)))
				}

				displayName := core.SanitizeUntrustedText(zid, 64)
				if zname != "" {
					displayName = redactor.RedactDomain(core.SanitizeUntrustedText(zname, 128))
				}
				out = append(out, zoneSettingsReport{
					ZoneID:           core.SanitizeUntrustedText(zid, 64),
					ZoneName:         displayName,
					Plan:             plan,
					SSLMode:          core.SanitizeUntrustedText(sslMode, 24),
					AlwaysUseHTTPS:   alwaysHTTPS,
					SecurityLevel:    core.SanitizeUntrustedText(secLevel, 24),
					WAFEnabled:       wafEnabled,
					ManagedRulesetOn: managedOn,
					ExposedRecords:   redactedExposed,
					Weaknesses:       weak,
				})
			}
			if zoneFilter != "" && len(out) == 0 {
				return nil, fmt.Errorf("no stored Cloudflare settings for %q", core.SanitizeUntrustedText(toolWord(args, "zone"), 64))
			}
			return map[string]any{"zones": out}, nil
		},
	}
}

func cloudflareBlockTool(cfg *core.Config, enforcer *containment.Enforcer, redactor *llm.Redactor, opts edgeToolsOptions) toolbridge.Tool {
	return toolbridge.Tool{
		Name:        "cloudflare_block",
		Act:         core.ActChange,
		Judged:      true,
		Description: "Challenge or block one public IP address at Cloudflare, for the site that KYUU may protect. The person may have to say yes on the page first.",
		Schema: map[string]any{
			"type":     "object",
			"required": []string{"address"},
			"properties": map[string]any{
				"address":  map[string]any{"type": "string", "description": "Public IP address (or placeholder) to block or challenge."},
				"action":   map[string]any{"type": "string", "enum": []string{"managed_challenge", "block"}, "description": "WAF action (default managed_challenge)."},
				"lifetime": map[string]any{"type": "string", "description": "Duration before expiry, e.g. 1h, 24h (max 168h)."},
				"reason":   map[string]any{"type": "string", "description": "Short reason recorded in the ledger."},
			},
		},
		Run: func(ctx context.Context, args map[string]any) (any, error) {
			if cfg == nil || !cfg.Cloudflare.WAF.Enabled {
				return nil, errors.New("KYUU may only read Cloudflare: the person adds the token for blocking on the Assets page, under Cloudflare")
			}
			rawAddr := strings.TrimSpace(redactor.Restore(toolWord(args, "address")))
			addr, err := netip.ParseAddr(rawAddr)
			if err != nil || !addr.IsValid() || addr.Zone() != "" {
				return nil, errors.New("address must be a valid single IP address")
			}
			ip := addr.Unmap().String()

			action := strings.ToLower(toolWord(args, "action"))
			if action == "" {
				action = string(cloudflare.WAFActionManagedChallenge)
			}
			if action != string(cloudflare.WAFActionManagedChallenge) && action != string(cloudflare.WAFActionBlock) {
				return nil, fmt.Errorf("action must be %q or %q", cloudflare.WAFActionManagedChallenge, cloudflare.WAFActionBlock)
			}

			var ttl time.Duration
			if rawLife := toolWord(args, "lifetime"); rawLife != "" {
				parsed, err := parseFlexibleDuration(rawLife)
				if err != nil || parsed <= 0 || parsed > edgeToolMaxTTL {
					return nil, fmt.Errorf("invalid lifetime %q (must be >0 and <=168h)", core.SanitizeUntrustedText(rawLife, 32))
				}
				ttl = parsed
			}

			reason := core.SanitizeUntrustedText(toolWord(args, "reason"), 120)
			if reason == "" {
				reason = "agent cloudflare_block"
			}

			cand := containment.Candidate{
				Key:       string(containment.ActionBlockSource) + "||" + ip,
				Kind:      containment.ActionBlockSource,
				Severity:  core.RiskHigh,
				Source:    "agent",
				Summary:   reason,
				Confirmed: opts.Named == nil || opts.Named(ip),
				Block: &containment.SourceBlockSpec{
					Source:     ip,
					Edge:       true,
					EdgeAction: cloudflare.WAFAction(action),
				},
			}
			out, err := enforcer.ProcessDirect(ctx, cand, ttl, opts.Actor, "", false)
			if out.Record.ID != "" && opts.Done != nil {
				opts.Done(out.Record)
			}
			if err != nil && out.Record.ID == "" {
				return nil, errors.New(redactor.RedactText(err.Error()))
			}
			res := map[string]any{
				"id":      out.Record.ID,
				"event":   out.Event,
				"status":  string(out.Record.Status),
				"action":  action,
				"address": redactor.RedactIP(ip),
			}
			if out.Record.Status == core.EnforcementDrafted {
				res["note"] = readOnlyNote(opts.Lang)
			} else if out.Record.ExpiresAt != nil && !out.Record.ExpiresAt.IsZero() {
				res[endOf(out.Record.Status == core.EnforcementPending)] = out.Record.ExpiresAt.UTC().Format(time.RFC3339)
			}
			if why := firstNonEmpty(out.Record.Error, out.Record.Reason); why != "" {
				res["reason"] = redactor.RedactText(core.SanitizeUntrustedText(why, 160))
			}
			if err != nil && out.Event == containment.EventFailed {
				return nil, errors.New(redactor.RedactText(err.Error()))
			}
			return res, nil
		},
	}
}

func cloudflareUnderAttackTool(cfg *core.Config, st *store.Store, wafGate *cloudflare.WAFApprovalGate, actor, lang string, nowFn func() time.Time) toolbridge.Tool {
	return toolbridge.Tool{
		Name:        "cloudflare_under_attack",
		Act:         core.ActChange,
		Description: "Enable Cloudflare Under Attack mode for the configured WAF zone through the WAF gate, automatically restoring the previous level at expiry.",
		About: func(ctx context.Context, args map[string]any) string {
			about := strings.TrimSpace(cfg.Cloudflare.WAF.ZoneID)
			if st != nil {
				zones, _ := st.ListCloudflareZones(ctx)
				for _, z := range zones {
					if z.ZoneID == about && z.ZoneName != "" {
						about = z.ZoneName
						break
					}
				}
			}
			if ttl, err := parseFlexibleDuration(toolWord(args, "lifetime")); err == nil && ttl > 0 {
				about += " · " + lasts(ttl, lang)
			}
			return about
		},
		Schema: map[string]any{
			"type":     "object",
			"required": []string{"lifetime"},
			"properties": map[string]any{
				"lifetime": map[string]any{"type": "string", "description": "Duration before restoring the prior security level, e.g. 30m, 2h (max 168h)."},
				"reason":   map[string]any{"type": "string", "description": "Short reason recorded in the ledger."},
			},
		},
		Run: func(ctx context.Context, args map[string]any) (any, error) {
			if wafGate == nil || !wafGate.Enabled() || cfg == nil || !cfg.Cloudflare.WAF.Enabled || !cfg.Cloudflare.WAF.UnderAttack.Enabled {
				return nil, errors.New("cloudflare under_attack is not configured")
			}
			rawLife := toolWord(args, "lifetime")
			ttl, err := parseFlexibleDuration(rawLife)
			if err != nil || ttl <= 0 || ttl > edgeToolMaxTTL {
				return nil, fmt.Errorf("invalid lifetime %q (must be >0 and <=168h)", core.SanitizeUntrustedText(rawLife, 32))
			}
			reason := core.SanitizeUntrustedText(toolWord(args, "reason"), 120)
			if reason == "" {
				reason = "agent cloudflare_under_attack"
			}
			now := nowFn()
			req, err := wafGate.CreateRequest(cloudflare.WAFMitigationRequest{
				Action:      cloudflare.WAFActionUnderAttack,
				Reason:      reason,
				RequestedBy: actor,
				RequestedAt: now,
				ExpiresAt:   now.Add(ttl),
			})
			if err != nil {
				return nil, err
			}
			applied, err := wafGate.ApproveAndExecute(ctx, req, cloudflare.HumanApproval{
				RequestID:  req.RequestID,
				ApproverID: actor,
				ApprovedAt: now,
				Channel:    "agent",
				Note:       reason,
			})
			if err != nil {
				return nil, err
			}
			return map[string]any{
				"request_id":              applied.RequestID,
				"zone_id":                 applied.ZoneID,
				"action":                  string(applied.Action),
				"previous_security_level": applied.PreviousSecurityLevel,
				"expires_at":              applied.ExpiresAt.UTC().Format(time.RFC3339),
			}, nil
		},
	}
}

func lasts(d time.Duration, lang string) string {
	key, n := "minutes", math.Ceil(d.Minutes())
	if d%time.Hour == 0 {
		key, n = "hours", d.Hours()
	}
	return wording.Of(lang).Console(key, wording.Vars{"n": strconv.Itoa(int(n))})
}

func filterEdgeZones(cfg *core.Config, stored []store.CloudflareZoneStatus, filter string) []store.CloudflareZoneStatus {
	byID := make(map[string]store.CloudflareZoneStatus, len(stored))
	for _, z := range stored {
		byID[z.ZoneID] = z
	}
	var all []store.CloudflareZoneStatus
	if cfg != nil && len(cfg.Cloudflare.ZoneIDs) > 0 {
		for _, raw := range cfg.Cloudflare.ZoneIDs {
			zid := strings.TrimSpace(raw)
			if zid == "" {
				continue
			}
			if z, ok := byID[zid]; ok {
				all = append(all, z)
			} else {
				all = append(all, store.CloudflareZoneStatus{ZoneID: zid})
			}
		}
	} else {
		all = stored
	}
	if filter == "" {
		return all
	}
	var matched []store.CloudflareZoneStatus
	for _, z := range all {
		if strings.EqualFold(z.ZoneID, filter) || (z.ZoneName != "" && strings.EqualFold(z.ZoneName, filter)) {
			matched = append(matched, z)
		}
	}
	return matched
}
