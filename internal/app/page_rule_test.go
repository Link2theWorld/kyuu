package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// KYUU asks for a rule about one page while many networks attack it, never carries it out by itself, and leaves it when the
// limit would be no help or nobody can tell what it should be.
func TestRuleForAPageUnderAttack(t *testing.T) {
	for name, tc := range map[string]struct {
		rule, page         string
		hours              int // of the log before the attack
		perMinute, clients int // ordinary requests, and those of the attack
		want               string
	}{
		"registrations":            {rule: core.RuleLiveCrowdClaims, page: "/register", hours: 6, perMinute: 3, clients: 900, want: "POST /register 6 1 of 150"},
		"a surge for one page":     {rule: core.RuleLiveTrafficSurge, hours: 6, perMinute: 3, clients: 900, want: "POST /register 6 1 of 150"},
		"few of them":              {rule: core.RuleLiveCrowdClaims, page: "/register", hours: 6, perMinute: 30, clients: 60},
		"nobody knows how many":    {rule: core.RuleLiveCrowdClaims, page: "/register", perMinute: 3, clients: 900},
		"the whole site":           {rule: core.RuleLiveCrowdClaims, page: "/", hours: 6, perMinute: 3, clients: 900},
		"a page with an open part": {rule: core.RuleLiveCrowdClaims, page: "/users/{id}/key", hours: 6, perMinute: 3, clients: 900},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, dir := context.Background(), t.TempDir()
			lab := newWakeLab(t, core.AutoDefenseModeAuto, func(o *AutoDefenseServiceConfig) {
				o.Config.Targets[0].Type = "local"
				o.Config.Enforcement.LocalWAF = core.LocalWAFConfig{Enabled: true, Engine: "nginx", SnippetDir: filepath.Join(dir, "waf")}
				o.Policy.WAFBackend, o.HotDeployOptions.LocalWAFRunner = "local_nginx", testAppLocalWAFRunner{}
			})
			page, now := tc.page, lab.clock().Truncate(time.Minute)
			if page == "" {
				page = "/register"
			}
			var log strings.Builder
			line := func(at time.Time, client string) {
				fmt.Fprintf(&log, "%s - - [%s] \"POST %s HTTP/1.1\" 200 12 \"-\" \"Mozilla/5.0\"\n", client, at.Format("02/Jan/2006:15:04:05 -0700"), page)
			}
			for m := -tc.hours * 60; m < 0; m++ {
				for i := range tc.perMinute {
					line(now.Add(time.Duration(m)*time.Minute-crowdSince), fmt.Sprintf("192.0.2.%d", i+1))
				}
			}
			for i := range tc.clients {
				line(now, fmt.Sprintf("2001:db8:%x::1", i+1))
			}
			path := filepath.Join(dir, "access.log")
			if err := os.WriteFile(path, []byte(log.String()), 0o600); err != nil {
				t.Fatal(err)
			}

			n := anomaly.Notice{Rule: tc.rule, At: now, Log: path}
			if tc.page != "" {
				n.Method, n.Page = "POST", tc.page
			}
			id, _, err := lab.svc.askForPageRule(ctx, n)
			if err != nil || (id == "") != (tc.want == "") {
				t.Fatalf("asked %q, %v", id, err)
			}
			if id == "" {
				return
			}
			rec, err := lab.svc.st.GetEnforcementRecord(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			p := rec.PageRule()
			if rec.Status != core.EnforcementPending || rec.Reason != string(core.AskAllVisitors) || p == nil || p.Minutes != 60 {
				t.Fatalf("%+v %+v", rec, p)
			}
			if got := fmt.Sprintf("%s %d 1 of %d", p.Page, p.Limit, p.OneIn); got != tc.want {
				t.Errorf("%s, want %s", got, tc.want)
			}
			if again, _, err := lab.svc.askForPageRule(ctx, n); again != "" && again != id || err != nil {
				t.Errorf("asked again: %s %v", again, err)
			}
		})
	}
}

// Nobody can stretch a rule about a page to a site, or to a time without an end.
func TestPageRuleStaysSmall(t *testing.T) {
	good := cloudflare.WAFRuleSpec{Backend: "local_nginx", Action: cloudflare.WAFActionRateLimit, TTL: time.Hour, Predicate: cloudflare.WAFRulePredicate{
		Methods: []string{"POST"}, Crowd: &cloudflare.WAFCrowdPredicate{Path: "/register", Seen: 900, Limit: 6}}}
	if _, _, err := cloudflare.ValidateWAFRuleSpec(good, cloudflare.WAFRuleGuard{}); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*cloudflare.WAFRuleSpec){
		"the site":            func(s *cloudflare.WAFRuleSpec) { s.Predicate.Crowd.Path = "/" },
		"any method":          func(s *cloudflare.WAFRuleSpec) { s.Predicate.Methods = nil },
		"a day":               func(s *cloudflare.WAFRuleSpec) { s.TTL = 24 * time.Hour },
		"a path of KYUU":      func(s *cloudflare.WAFRuleSpec) { s.Predicate.Crowd.Path = "/healthz" },
		"a block of the page": func(s *cloudflare.WAFRuleSpec) { s.Action = cloudflare.WAFActionBlock },
	} {
		s, crowd := good, *good.Predicate.Crowd
		s.Predicate.Crowd = &crowd
		change(&s)
		if _, _, err := cloudflare.ValidateWAFRuleSpec(s, cloudflare.WAFRuleGuard{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
