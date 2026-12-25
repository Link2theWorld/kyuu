package containment

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// pf on macOS and BSD has an anchor for each action, com.kyuu/enf_<id>, so that a change touches no other rule. pf reads
// these anchors only when a line of its main ruleset says so. KYUU does not edit that ruleset: without the line, or while
// pf is off, a rule would do nothing, and Enforce fails. pf does not end rules by itself.
const (
	pfAnchor = "com.kyuu"
	pfLine   = `anchor "` + pfAnchor + `/*"`
)

var pfLabel = regexp.MustCompile(`label "kyuu-(enf_[0-9a-f]{12})\|([^|"]*)\|([0-9]+)"`)

func (c *LocalHostChannel) pfctl(ctx context.Context, stdin string, args ...string) (string, error) {
	return c.cfg.Run(ctx, stdin, append([]string{"/sbin/pfctl"}, args...)...)
}

// pfInForce fails when rules in the anchors of KYUU would do nothing.
func (c *LocalHostChannel) pfInForce(ctx context.Context) error {
	info, err := c.pfctl(ctx, "", "-s", "info")
	if err != nil {
		return err
	}
	if !strings.Contains(info, "Status: Enabled") {
		return errors.New("pf is off on this machine")
	}
	rules, err := c.pfctl(ctx, "", "-s", "rules")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(rules, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), pfLine) {
			return nil
		}
	}
	return fmt.Errorf("pf does not read the rules of KYUU: the line %s is missing in /etc/pf.conf", pfLine)
}

func (c *LocalHostChannel) enforcePF(ctx context.Context, req EnforceRequest) (EnforceReceipt, error) {
	rc := EnforceReceipt{Op: string(req.Op), Status: "ok", ID: req.ID, Backend: "pf", Families: "4,6", Time: c.cfg.Clock().UTC().Truncate(time.Second)}
	fail := func(err error) (EnforceReceipt, error) {
		rc.Status = "error"
		return rc, fmt.Errorf("containment: pf: %w", err)
	}
	switch req.Op {
	case EnforceApply, EnforceRenew, EnforceChange:
		rules, err := pfRules(req)
		if err != nil {
			return fail(err)
		}
		if err := c.pfInForce(ctx); err != nil {
			return fail(err)
		}
		if _, err := c.pfctl(ctx, strings.Join(rules, "\n")+"\n", "-a", pfAnchor+"/"+req.ID, "-f", "-"); err != nil {
			return fail(err)
		}
		if req.Kind == ActionBlockSource && len(req.Owners) == 0 {
			// Connections that are open pass without a look at the rules.
			anywhere := map[int]string{4: "0.0.0.0/0", 6: "::/0"}[enforceFamilyOf(req.Src)]
			_, _ = c.pfctl(ctx, "", "-k", req.Src)
			_, _ = c.pfctl(ctx, "", "-k", anywhere, "-k", req.Src)
		}
		there, err := c.pfActions(ctx, req.ID)
		if err != nil {
			rc.Error = "read_failed"
			return fail(err)
		}
		if rc.Rules = len(rules); !slices.ContainsFunc(there, func(a HostAction) bool { return a.Rules == len(rules) }) {
			return fail(errors.New("the rules were accepted but are not there"))
		}
		rc.Expires = enforceTime(req.Expires)
		return rc, nil
	case EnforceRollback, EnforceOff:
		ids := []string{req.ID}
		if req.Op == EnforceOff {
			var err error
			if ids, err = c.pfAnchors(ctx); err != nil {
				return fail(err)
			}
		}
		// Every anchor is tried, whatever became of the one before. What pf lists afterwards tells what is left.
		said := make(map[string]error)
		for _, id := range ids {
			_, said[id] = c.pfctl(ctx, "", "-a", pfAnchor+"/"+id, "-F", "rules")
		}
		left, err := c.pfActions(ctx, ids...)
		var why []string
		for _, a := range left {
			rc.Left = append(rc.Left, fmt.Sprintf("pf,%s/%s,%d", pfAnchor, a.ID, a.Rules))
			if said[a.ID] != nil {
				why = append(why, said[a.ID].Error())
			}
		}
		if err != nil {
			rc.Error = "read_failed"
			why = append(why, err.Error())
		}
		if len(rc.Left) > 0 {
			rc.Error = "rules_left"
			why = append([]string{"rules are left (" + strings.Join(rc.Left, " ") + ")"}, why...)
		}
		if len(why) > 0 {
			return fail(errors.New(strings.Join(why, "; ")))
		}
		return rc, nil
	default:
		ids, err := c.pfAnchors(ctx)
		if err != nil {
			return fail(err)
		}
		actions, err := c.pfActions(ctx, ids...)
		if err != nil {
			rc.Error = "read_failed"
			return fail(err)
		}
		inForce := c.pfInForce(ctx) == nil
		rc.Active = make(map[string]int)
		for _, a := range actions {
			if a.State == RulesInEffect && !inForce {
				a.State = RulesUnused
			}
			rc.Active[a.ID] = a.Rules
			rc.Actions = append(rc.Actions, a)
			rc.InspectRules = append(rc.InspectRules, EnforceInspectedRule{ID: a.ID, Chain: pfAnchor + "/" + a.ID, Expires: a.Expires})
		}
		return rc, nil
	}
}

// pfAnchors lists the actions that have an anchor.
func (c *LocalHostChannel) pfAnchors(ctx context.Context) ([]string, error) {
	out, err := c.pfctl(ctx, "", "-a", pfAnchor, "-s", "Anchors")
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, name := range strings.Fields(out) {
		if id := strings.TrimPrefix(name, pfAnchor+"/"); ValidEnforceID(id) {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// pfActions reads the rules of the actions. The error names those that could not be read.
func (c *LocalHostChannel) pfActions(ctx context.Context, ids ...string) ([]HostAction, error) {
	var (
		out    []HostAction
		unread []string
		why    error
	)
	for _, id := range ids {
		rules, err := c.pfctl(ctx, "", "-a", pfAnchor+"/"+id, "-s", "rules")
		if err != nil {
			unread, why = append(unread, id), err
			continue
		}
		if m := pfLabel.FindAllStringSubmatch(rules, -1); len(m) > 0 {
			a := HostAction{ID: id, State: RulesInEffect, Expires: m[0][2], Rules: len(m)}
			if m[0][3] != strconv.Itoa(len(m)) {
				a.State = RulesPartial
			}
			out = append(out, a)
		}
	}
	if len(unread) > 0 {
		return out, fmt.Errorf("the rules of %s could not be read: %w", strings.Join(unread, " "), why)
	}
	return out, nil
}

// pfRules renders the rules of one action.
func pfRules(req EnforceRequest) ([]string, error) {
	client, sshPort := sshClient()
	var rules []string
	switch req.Kind {
	case ActionBlockSource:
		src, err := core.ParseAddrOrPrefix(req.Src)
		if err != nil {
			return nil, err
		}
		if client.IsValid() && src.Contains(client) {
			return nil, fmt.Errorf("%s contains the address of this SSH session", req.Src)
		}
		// pf cannot tell the packets of an open connection by themselves, so the owner stays free of the block.
		for _, o := range req.Owners {
			rules = append(rules, "pass in quick from "+o+" to any", "pass out quick from any to "+o)
		}
		rules = append(rules, "block drop in quick from "+src.String()+" to any", "block drop out quick from any to "+src.String())
	case ActionRestrictServicePort:
		if req.Port == 22 || strconv.Itoa(req.Port) == sshPort {
			return nil, fmt.Errorf("port %d carries SSH", req.Port)
		}
		allow := append(append(slices.Clone(builtinAllowV4), builtinAllowV6...), req.Allow...)
		if client.IsValid() {
			allow = append(allow, client.String())
		}
		to := fmt.Sprintf("to any port %d", req.Port)
		rules = []string{
			"pass in quick proto tcp from { " + strings.Join(allow, ", ") + " } " + to,
			"block drop in quick proto tcp from any " + to,
		}
	default:
		// pf blocks a source that is over a limit until somebody lets it in again, and does not look into packets.
		return nil, fmt.Errorf("%s is not possible with pf", req.Kind)
	}
	for i := range rules {
		rules[i] += fmt.Sprintf(` label "kyuu-%s|%s|%d"`, req.ID, enforceTime(req.Expires), len(rules))
	}
	return rules, nil
}
