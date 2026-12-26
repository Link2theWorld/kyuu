package app

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// More sources attack than KYUU looks at one by one. The rest goes onto one list, without the address of the owner, and
// only once a person agreed, where KYUU asks first or the log names none of several servers.
func TestTheRestOfABotnetIsBlocked(t *testing.T) {
	for name, tc := range map[string]struct {
		mode         string
		unsure, asks bool
	}{
		"auto":            {core.AutoDefenseModeAuto, false, false},
		"asks":            {core.AutoDefenseModeApproveOnly, false, true},
		"unsure server":   {core.AutoDefenseModeAuto, true, true},
		"unsure and asks": {core.AutoDefenseModeApproveOnly, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := context.Background()
				host := &recordingHostChannel{}
				lab := newWakeLab(t, tc.mode, func(o *AutoDefenseServiceConfig) {
					o.Policy.AllowWAFModify = false
					if !tc.unsure {
						o.Config.Targets[0].Type = "local"
					}
					host.available = map[string]bool{"host-01": true}
					o.HotDeployOptions = HotDeployOptions{Host: host}
				})
				const owner = "198.51.100.40"
				if err := lab.st.SeeOwner(ctx, core.Owner{Address: owner, How: core.OwnerByKey, Server: "host-01", LastSeen: lab.clock()}); err != nil {
					t.Fatal(err)
				}
				attack := func(from, to int) {
					for n := from; n <= to; n++ {
						ev := scanOf(lab.clock(), fmt.Sprintf("198.51.100.%d", n), "/.env")
						ev.TargetID = ""
						lab.svc.SubmitAnomaly(ctx, ev)
						synctest.Wait()
					}
					time.Sleep(time.Minute)
					synctest.Wait()
				}
				blocked := func() (out []string) {
					host.mu.Lock()
					defer host.mu.Unlock()
					for _, r := range host.rules["host-01"] {
						if r.Src != "" {
							out = append(out, r.Src)
						}
						for _, s := range r.Sources {
							out = append(out, s.Source)
						}
					}
					return out
				}
				attack(1, 60)
				if tc.asks {
					if got := blocked(); len(got) > 0 {
						t.Fatalf("blocked before anybody agreed: %v", got)
					}
					_, finish, err := lab.svc.hotDeployRT.Enforcer.AnswerAttack(ctx, core.AttackID("host-01", core.DeedProbes), true, "alice", "cli")
					if err != nil {
						t.Fatal(err)
					}
					if out := finish(ctx); out.Err != nil {
						t.Fatal(out.Err)
					}
				}
				if got := blocked(); len(got) != 59 || slices.Contains(got, owner) {
					t.Errorf("%d sources are blocked, want all but %s: %v", len(got), owner, got)
				}
				attack(61, 80)
				if got := blocked(); len(got) != 79 || slices.Contains(got, owner) {
					t.Errorf("%d sources are blocked, want all but %s: %v", len(got), owner, got)
				}
			})
		})
	}
}

// siteBehindProxy writes the requests to a log that has the address of the proxy for every visitor.
type siteBehindProxy struct {
	log string
	now func() time.Time
}

func (s siteBehindProxy) RoundTrip(req *http.Request) (*http.Response, error) {
	f, err := os.OpenFile(s.log, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	_, err = fmt.Fprintf(f, "203.0.113.80 - - [%s] \"GET %s HTTP/1.1\" 200 512 \"-\" \"%s\"\n", s.now().Format("02/Jan/2006:15:04:05 -0700"), req.URL.RequestURI(), req.UserAgent())
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: req}, err
}

// The log of a site behind a proxy has one address for all visitors, attackers among them. KYUU finds that out by a visit of
// its own, before anybody attacks.
func TestProxyIsKnownByAnOwnVisit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		log := filepath.Join(t.TempDir(), "access.log")
		if err := os.WriteFile(log, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		host := &recordingHostChannel{available: map[string]bool{"host-01": true}}
		lab := newWakeLab(t, core.AutoDefenseModeAuto, func(o *AutoDefenseServiceConfig) {
			o.Policy.AllowWAFModify = false
			o.Config.Targets[0].Type = "local"
			o.HotDeployOptions = HotDeployOptions{Host: host}
			o.AccessLogPaths, o.LogPollInterval = []string{log}, 5*time.Second
			o.Global.HTTPClient = &http.Client{Transport: siteBehindProxy{log, o.Global.Now}}
			if _, err := o.Store.UpsertFacts(ctx, []core.Fact{siteFact("host-01", collectors.FactHostProxyRoute, "shop", map[string]any{"host": "shop.example.com", "listen": "443 ssl"})}); err != nil {
				t.Fatal(err)
			}
		})
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		rec, err := lab.svc.SubmitAndWait(ctx, scanOf(lab.clock(), "203.0.113.80", "/.env"))
		if err != nil || rec.Result == nil || rec.Result.ActionStatuses["pending_approval"] != 1 || len(host.rules["host-01"]) > 0 {
			t.Fatalf("%+v, %v, rules %v", rec.Result, err, host.rules)
		}
	})
}
