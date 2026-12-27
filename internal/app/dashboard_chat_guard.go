package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/toolbridge"
)

const (
	// chatGuardActor makes the engine treat what the agents want like everything that KYUU decides by itself: it looks
	// for the owner's address first, and takes a change back when the server stops answering.
	chatGuardActor   = "kyuu:chat"
	maxListedActions = 40
)

// guardTools block and unblock. Whether a block takes effect, waits for the person or is refused is up to the
// enforcement engine and its mode.
func (r *chatRun) guardTools() []toolbridge.Tool {
	rt := r.c.cfg.EnforceRT
	if rt == nil || rt.enforcer == nil || r.c.cfg.Ledger == nil {
		return nil
	}
	ctrl, err := containment.NewHotDeployController(containment.HotDeployConfig{
		Mode: containment.ModeAuto, Enforcer: rt.enforcer, Ledger: r.c.cfg.Ledger, Actor: chatGuardActor, // the engine narrows the mode
		Clock: r.c.cfg.Global.nowUTC, DefaultTTL: rt.defaultTTL,
		// auto_defense.allow_firewall_hot_deploy is about KYUU waking up by itself. Here a person asked.
		AllowFirewallHotDeploy: true,
	})
	if err != nil {
		return nil
	}
	text, number := map[string]any{"type": "string"}, map[string]any{"type": "integer"}
	schema := func(required []string, props map[string]any) map[string]any {
		return map[string]any{"type": "object", "properties": props, "required": required}
	}
	block := func(ctx context.Context, args map[string]any, req containment.FirewallHotDeployRequest) (any, error) {
		req.TargetID = toolWord(args, "server")
		if !slices.ContainsFunc(r.c.cfg.Config.Targets, func(t core.TargetConfig) bool { return t.ID == req.TargetID }) {
			return nil, errors.New("server has to be the id of a server of this person")
		}
		req.Reason, req.Actor = toolWord(args, "reason"), chatGuardActor
		req.TTL = time.Duration(toolNumber(args, "hours")) * time.Hour
		res, err := ctrl.HotDeployFirewallRule(ctx, req)
		if res.ActionID != "" {
			if recs, err := rt.enforcer.List(ctx, core.EnforcementFilter{ID: res.ActionID, Limit: 1}); err == nil {
				r.showActions(recs)
			}
		}
		if err != nil && res.RefusalReason == "" {
			return nil, err
		}
		out := map[string]any{"status": res.Status, "why": res.RefusalReason, "note": guardNote[res.Status]}
		if res.Status == "drafted" {
			out["note"] = readOnlyNote(r.lang)
		}
		if res.Status == "applied" || res.Status == "queued_approval" {
			out[endOf(res.Status == "queued_approval")] = res.ExpiresAt
		}
		return out, nil
	}
	return []toolbridge.Tool{{
		Name: "list_blocks", Act: core.ActLook,
		Description: "Lists what KYUU blocks now or wants to block, newest first: id, kind, server, subject, status, end.",
		Schema:      schema([]string{}, map[string]any{}),
		Run: func(ctx context.Context, _ map[string]any) (any, error) {
			recs, err := rt.enforcer.List(ctx, core.EnforcementFilter{
				Statuses: []core.EnforcementStatus{core.EnforcementActive, core.EnforcementApplying, core.EnforcementPending}, Limit: maxListedActions,
			})
			if err != nil {
				return nil, err
			}
			out := make([]map[string]any, 0, len(recs))
			for _, rec := range recs {
				out = append(out, map[string]any{"id": rec.ID, "kind": rec.Kind, "server": rec.TargetID, "subject": rec.Subject, "status": string(rec.Status), endOf(rec.Status == core.EnforcementPending): rec.ExpiresAt})
			}
			return map[string]any{"blocks": out}, nil
		},
	}, {
		Name: "block_address", Act: core.ActChange, Judged: true,
		Description: "Blocks an address or a network on the firewall of a server for some hours. The person may have to say yes on the page first.",
		Schema:      schema([]string{"server", "address", "reason"}, map[string]any{"server": text, "address": text, "hours": number, "reason": text}),
		Run: func(ctx context.Context, args map[string]any) (any, error) {
			address := toolWord(args, "address")
			return block(ctx, args, containment.FirewallHotDeployRequest{
				Kind: containment.ActionBlockSource, Source: address, Confirmed: names(r.text, address), // else only the AI thinks that it attacks
			})
		},
	}, {
		Name: "close_port", Act: core.ActChange, Judged: true,
		Description: "Closes a port of a server to the internet for some hours. Addresses of the person and local ones keep access. The person may have to say yes first.",
		Schema:      schema([]string{"server", "port", "reason"}, map[string]any{"server": text, "port": number, "service": text, "hours": number, "reason": text}),
		Run: func(ctx context.Context, args map[string]any) (any, error) {
			return block(ctx, args, containment.FirewallHotDeployRequest{Kind: containment.ActionRestrictServicePort, Port: toolNumber(args, "port"), Service: toolWord(args, "service")})
		},
	}, {
		Name: "lift_block", Act: core.ActChange,
		About: func(ctx context.Context, args map[string]any) string {
			recs, err := rt.enforcer.List(ctx, core.EnforcementFilter{ID: toolWord(args, "id"), Limit: 1})
			if err != nil || len(recs) == 0 {
				return toolWord(args, "id")
			}
			return strings.TrimSpace(recs[0].Subject + " " + recs[0].TargetID)
		},
		Description: "Ends a block of KYUU. id comes from list_blocks.",
		Schema:      schema([]string{"id", "reason"}, map[string]any{"id": text, "reason": text}),
		Run: func(ctx context.Context, args map[string]any) (any, error) {
			rec, err := rt.enforcer.Rollback(ctx, toolWord(args, "id"), firstNonEmpty(r.actor, chatGuardActor), toolWord(args, "reason"))
			if err != nil {
				return nil, fmt.Errorf("not lifted: %w", err)
			}
			r.showActions([]core.EnforcementRecord{rec})
			return map[string]any{"status": string(rec.Status)}, nil
		},
	}}
}

// guards says whether there is something that the blocking agent can work with.
func (r *chatRun) guards() bool { return len(r.guardTools())+len(r.edgeTools(nil)) > 0 }

// edgeTools read and change Cloudflare, when it is connected.
func (r *chatRun) edgeTools(red *llm.Redactor) []toolbridge.Tool {
	cfg, rt := r.c.cfg.Config, r.c.cfg.EnforceRT
	if cfg == nil || !cfg.Cloudflare.Enabled || r.c.cfg.Store == nil {
		return nil
	}
	opts := edgeToolsOptions{
		Actor: chatGuardActor, Approver: r.actor, Now: r.c.cfg.Global.nowUTC,
		Named: func(address string) bool { return names(r.text, address) },
		Done:  func(rec core.EnforcementRecord) { r.showActions([]core.EnforcementRecord{rec}) },
		Lang:  r.lang,
	}
	var enforcer *containment.Enforcer
	var gate *cloudflare.WAFApprovalGate
	if rt != nil && r.c.cfg.Ledger != nil {
		enforcer = rt.enforcer
		gate, _ = newWAFGate(r.c.cfg.Global, cfg, r.c.cfg.Vault, r.c.cfg.Ledger) // nil: without Under Attack
	}
	return edgeTools(cfg, r.c.cfg.Store, enforcer, gate, red, opts)
}

// guardNote says what a status means, since the summary of the agent has to be right about it.
var guardNote = map[string]string{
	"applied":         "in effect",
	"queued_approval": "NOT in effect: it waits on this page until the person says yes",
	"simulated":       "NOT in effect: nothing was changed",
	"refused":         "NOT in effect: refused",
	"failed":          "NOT in effect: it failed",
}

// askFirst is what the page calls the mode that asks first.
var askFirst = map[string]string{"Simplified Chinese": "先问我", "Korean": "먼저 확인", "Japanese": "確認してから", "English": "Ask me first"}

func readOnlyNote(lang string) string {
	name := chatLanguage(lang)
	return fmt.Sprintf("NOT in effect, and nothing waits for a yes: the person works in read only. To block it they switch the working mode on the page %q to %q, then ask here again", abusePage[name], askFirst[name])
}

// names says whether the person wrote the address in the message.
func names(message, address string) bool {
	words := strings.FieldsFunc(message, func(c rune) bool { return !strings.ContainsRune("0123456789abcdefABCDEF:./", c) })
	return address != "" && slices.ContainsFunc(words, func(w string) bool { return strings.EqualFold(strings.Trim(w, ".:/"), strings.Trim(address, ".:/")) })
}

// endOf names the end of an action: that of its rule, or the last moment to say yes to it.
func endOf(waits bool) string {
	if waits {
		return "answer_before"
	}
	return "until"
}

func toolWord(args map[string]any, name string) string {
	s, _ := args[name].(string)
	return core.SanitizeUntrustedText(strings.TrimSpace(s), 200)
}

func toolNumber(args map[string]any, name string) int {
	n, _ := args[name].(float64)
	return int(max(0, min(n, 1<<20)))
}
