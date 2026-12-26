package app

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	// pageRuleAgain is the least time between two looks at the log for the same attack.
	pageRuleAgain = 10 * time.Minute
	// pageRuleOrdinary is how far a log has to go back before the attack to show how often people ask for a page.
	pageRuleOrdinary = time.Hour
	// crowdSince is how long before its notice a crowd can have begun, and surgeSince a surge.
	crowdSince = time.Hour
	surgeSince = 5 * time.Minute
)

// What became of the rule for the page that a crowd attacks. The finding about the crowd says it.
const (
	pageRuleAsked    = "asked"
	pageRuleNotRead  = "include"   // nginx does not read the limits of KYUU
	pageRuleOwnLimit = "own_limit" // it has a limit of the owner, which does not go with one of KYUU
)

// pageLook is the last look at the log for one attack.
type pageLook struct {
	at      time.Time
	outcome string
}

func aboutCrowd(n anomaly.Notice) bool {
	return n.Rule == core.RuleLiveCrowdClaims || n.Rule == core.RuleLiveCrowdSignIns || n.Rule == core.RuleLiveTrafficSurge
}

func withPageRule(n anomaly.Notice, outcome string) anomaly.Notice {
	if outcome != "" {
		evidence := map[string]any{"page_rule": outcome}
		maps.Copy(evidence, n.Evidence)
		n.Evidence = evidence
	}
	return n
}

// asksForPages reports whether KYUU may ask for rules about pages.
func (s *AutoDefenseService) asksForPages() bool {
	_, acts := s.acts()
	return acts && s.policy.AllowWAFModify && s.hotDeployCtrl != nil && s.hotDeployCtrl.CanStopVisitors()
}

// tellOwner hands a notice to the board. For a crowd it asks about a rule for the page first, without keeping the reader of
// the log waiting.
func (s *AutoDefenseService) tellOwner(ctx context.Context, n anomaly.Notice) {
	if !aboutCrowd(n) || !s.asksForPages() {
		s.live.add(n)
		return
	}
	key, now := n.Rule+" "+n.Log, s.g.nowUTC()
	s.mu.Lock()
	last, known := s.pages[key]
	if s.pages == nil {
		s.pages = make(map[string]pageLook)
	}
	recent := known && now.Sub(last.at) < pageRuleAgain
	if !recent {
		s.pages[key] = pageLook{at: now, outcome: last.outcome}
	}
	s.mu.Unlock()
	if recent {
		s.live.add(withPageRule(n, last.outcome))
		return
	}
	s.watcherWG.Go(func() {
		_, outcome, err := s.askForPageRule(ctx, n)
		if err != nil && s.out != nil && ctx.Err() == nil {
			s.out(" KYUU auto-defense · error · no rule for the page under attack: " + core.SanitizeUntrustedText(err.Error(), 240))
		}
		s.mu.Lock()
		s.pages[key] = pageLook{at: now, outcome: outcome}
		s.mu.Unlock()
		s.live.add(withPageRule(n, outcome))
	})
}

// askForPageRule asks a person about a rule for the page that many networks attack together. It returns the ID of the
// request and what became of it, or nothing when there is no page that such a rule would help.
func (s *AutoDefenseService) askForPageRule(ctx context.Context, n anomaly.Notice) (id, outcome string, err error) {
	if !aboutCrowd(n) || n.Log == "" || !s.asksForPages() {
		return "", "", nil
	}
	since := crowdSince
	if n.Rule == core.RuleLiveTrafficSurge {
		if since = surgeSince; n.Client != "" { // one client makes the surge, and can be blocked
			return "", "", nil
		}
	}
	page, ok, err := anomaly.ReadPageTraffic(n.Log, n.Method, n.Page, n.At.Add(-since), s.g.nowUTC())
	if err != nil || !ok {
		return "", "", err
	}
	server := s.serverOfNotice(ctx, n)
	edge := s.behindCloudflare(server, page.Host)
	if want, err := cloudflare.NormalizeWAFBackend(s.policy.WAFBackend); err == nil && want != cloudflare.WAFBackendAuto {
		edge = want == cloudflare.WAFBackendCloudflare
	}
	spec := cloudflare.WAFRuleSpec{
		Backend:  s.hotDeployCtrl.PageRuleBackend(edge),
		TargetID: server,
		Action:   cloudflare.WAFActionManagedChallenge,
		Predicate: cloudflare.WAFRulePredicate{
			Methods: []string{page.Method},
			Crowd:   &cloudflare.WAFCrowdPredicate{Path: page.Path, Seen: page.Seen},
		},
		TTL:    min(cloudflare.DefaultCrowdTTL, s.policy.MaxTTL),
		Reason: fmt.Sprintf("Many networks ask for %s %s together", page.Method, page.Path),
		Actor:  cloudflare.AutoDefenseApproverID,
	}
	if page.Host != "" {
		spec.Predicate.Hostnames = []string{page.Host}
	}
	known := page.Before >= pageRuleOrdinary
	if known {
		spec.Predicate.Crowd.Usual = page.Usual
	} else {
		spec.Predicate.Crowd.Seen = 0
	}
	if spec.Backend != cloudflare.WAFBackendCloudflare {
		limit := cloudflare.CrowdLimit(page.Usual, page.Seen)
		if !known || limit == 0 {
			return "", "", nil
		}
		spec.Action, spec.Predicate.Crowd.Limit = cloudflare.WAFActionRateLimit, limit
	}
	if _, err := s.hotDeployCtrl.PreviewWAFRule(spec); err != nil {
		return "", "", nil // the start page, a page with a variable part, or one of KYUU
	}
	switch err := s.hotDeployCtrl.CheckPageRule(ctx, spec.Backend); {
	case errors.Is(err, cloudflare.ErrLocalWAFOwnLimit):
		return "", pageRuleOwnLimit, nil
	case errors.Is(err, cloudflare.ErrLocalWAFNotRead):
		return "", pageRuleNotRead, nil
	case err != nil:
		return "", "", err
	}
	res, err := s.hotDeployCtrl.DeployWAFRule(ctx, containment.WAFRuleDeployRequest{Spec: spec, Ask: core.AskAllVisitors})
	if err != nil || res.Status != "queued_approval" {
		return "", "", err
	}
	return res.ActionID, pageRuleAsked, nil
}

// askForPageRules asks about the pages of the crowds in logs that are read once. It returns the IDs of the requests.
func (s *AutoDefenseService) askForPageRules(ctx context.Context, notices []anomaly.Notice) ([]string, error) {
	last := make(map[string]int)
	for i, n := range notices {
		if aboutCrowd(n) {
			last[n.Rule+" "+n.Log] = i
		}
	}
	var asked []string
	var errs []error
	for _, key := range slices.Sorted(maps.Keys(last)) {
		n := &notices[last[key]]
		id, outcome, err := s.askForPageRule(ctx, *n)
		if err != nil {
			errs = append(errs, fmt.Errorf("no rule for the page under attack: %w", err))
		}
		if *n = withPageRule(*n, outcome); id != "" {
			asked = append(asked, id)
		}
	}
	return asked, errors.Join(errs...)
}
