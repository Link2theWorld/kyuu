package app

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/agents"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/traps"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

// runFixtureDefend runs a deterministic defend mission on a fixture directory. Its configuration has nothing but
// the address the decoys report to.
func runFixtureDefend(t *testing.T, fixtureDir string) (*agents.MissionReport, string) {
	t.Helper()
	t.Chdir(t.TempDir())
	cfgPath, cfg := newPartialAuditConfig(t)
	cfg.Serve.CanaryCallbackURL = "https://canary.example.com"
	savePartialAuditConfig(t, cfgPath, &cfg)
	var stdout, stderr bytes.Buffer
	g := GlobalOptions{
		ConfigPath: cfgPath,
		NoLLM:      true,
		NoColor:    true,
		Passphrase: "defend-decoys-passphrase",
		Stdout:     &stdout,
		Stderr:     &stderr,
		Now:        func() time.Time { return time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC) },
	}
	res, err := RunDefend(context.Background(), g, DefendOptions{
		Target:      fixtureDir,
		Mode:        "posture",
		AutoContain: "observe",
		StateDir:    t.TempDir(),
	})
	if err != nil {
		t.Fatalf("RunDefend(%s): %v\nstderr: %s", fixtureDir, err, stderr.String())
	}
	return res.Report, stdout.String()
}

// placements lists plugin, path and owner of each decoy, sorted.
func placements(files []core.TrapBundleFile, issued []core.IssuedTrap) []string {
	plugin := make(map[string]string, len(issued))
	for _, tr := range issued {
		plugin[tr.Location] = tr.PluginID
	}
	out := make([]string, 0, len(files))
	for _, f := range files {
		out = append(out, plugin[f.Path]+" "+f.Path+" "+f.OwnerSID)
	}
	sort.Strings(out)
	return out
}

func TestDefendPlansTheDecoysTrapPlanWould(t *testing.T) {
	host01, err := filepath.Abs(filepath.Join("..", "..", "demo", "fixtures", "host-01"))
	if err != nil {
		t.Fatal(err)
	}
	win01 := windowsFixtureTarget(t).FixturePath
	reg := core.NewRegistry()
	if err := traps.RegisterAll(reg); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name     string
		dir      string
		target   core.TargetConfig
		platform string
		want     []string
	}{
		{"host-01", host01, demoFixtureTarget(t, "host-01"), "", []string{
			"trap.fake_env /home/deploy_old/.env.prod.bak ",
			"trap.fake_env /srv/app/.env.prod.bak ",
		}},
		{"win-01", win01, windowsFixtureTarget(t), core.PlatformWindows, []string{
			`trap.fake_env C:\Users\svc-backup\.env.prod.bak S-1-5-21-3623811015-3361044348-30300820-1003`,
			`trap.fake_ops_doc C:\Users\alice\litellm\OPS-DB-RECOVERY.md S-1-5-21-3623811015-3361044348-30300820-1001`,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep, text := runFixtureDefend(t, tc.dir)
			b := rep.TrapBundle
			if b == nil || rep.TrapBundleError != "" {
				t.Fatalf("no trap bundle: %q\n%s", rep.TrapBundleError, text)
			}
			if b.Platform != tc.platform || len(b.Hosts) != 0 {
				t.Fatalf("bundle platform %q, %d hosts", b.Platform, len(b.Hosts))
			}
			if got := placements(b.Files, b.Traps); strings.Join(got, "\n") != strings.Join(tc.want, "\n") {
				t.Fatalf("defend placed:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}

			// The report lists the planned decoys, with registered plugins and paths on the target.
			if len(rep.DecoyProposals) != len(b.Traps) {
				t.Fatalf("%d proposals for %d decoys", len(rep.DecoyProposals), len(b.Traps))
			}
			for i, dp := range rep.DecoyProposals {
				if _, ok := reg.TrapPlugin(dp.PluginID); !ok || dp.Location != b.Traps[i].Location || strings.HasPrefix(dp.Location, tc.dir) {
					t.Fatalf("proposal %d: %+v", i, dp)
				}
			}
			header := fmt.Sprintf("\n Trap plan · %s · %d placements\n", b.ID, len(b.Traps))
			if !strings.Contains(text, header) || strings.Contains(text, "No trap plan") || strings.Contains(text, tc.dir+string(filepath.Separator)) {
				t.Fatalf("defend summary:\n%s", text)
			}
			if err := ui.ValidateCopy(text); err != nil {
				t.Fatalf("defend summary: %v", err)
			}

			// kyuu trap plan places the same decoys on the same fixture.
			var out bytes.Buffer
			_, g := auditedTrapPlanConfig(t, &out, tc.target)
			res, err := RunTrapPlan(context.Background(), g, TrapPlanOptions{OutputDir: filepath.Join(t.TempDir(), "bundle"), CallbackURL: "https://canary.example.com"})
			if err != nil {
				t.Fatalf("trap plan: %v", err)
			}
			if got := placements(res.Bundle.Files, res.Bundle.Traps); strings.Join(got, "\n") != strings.Join(tc.want, "\n") {
				t.Fatalf("trap plan placed:\n%s", strings.Join(got, "\n"))
			}
		})
	}
}
