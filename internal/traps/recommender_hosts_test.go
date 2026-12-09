package traps

import (
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
)

func hostFact(collector, target, kind, key string, data map[string]any) core.Fact {
	return core.Fact{Collector: collector, TargetID: target, Kind: kind, Key: key, Data: data}
}

func TestRecommendTraps_DecoysOnlyOnHostTargets(t *testing.T) {
	public := core.Reachability{Level: core.ReachPublicInferred}
	findings := []core.Finding{
		{ID: "f-aws", RuleID: "identity.unrotated_access_key", Module: "module-2-identity", Severity: core.RiskCritical, Reachability: public,
			Asset:    core.Asset{Type: "user", ID: "aws:491028374650:user:s3-backup-legacy", Name: "s3-backup-legacy", Host: "aws:491028374650"},
			Evidence: map[string]any{"username": "s3-backup-legacy"}},
		{ID: "f-gh", RuleID: "identity.org_admin_without_2fa", Module: "module-2-identity", Severity: core.RiskCritical,
			Asset: core.Asset{Type: "user", ID: "github:acme-saas:user:bob", Name: "bob", Host: "github:acme-saas"}},
		{ID: "f-k8s", RuleID: "zt06.privileged_pod", Severity: core.RiskCritical,
			Asset: core.Asset{Type: "pod", ID: "k3s-eu-01:pod:prod/metrics", Host: "k3s-eu-01", Location: "/var/run/docker.sock"}},
		{ID: "f-dns", RuleID: "zt02.public_management_dns", Severity: core.RiskHigh, Reachability: public,
			Asset: core.Asset{Type: "dns", ID: "cloudflare:acme-saas:ssh", Host: "cloudflare:acme-saas"}},
		{ID: "f-l0", RuleID: "zt02.public_database", Severity: core.RiskCritical, Reachability: public,
			Asset: core.Asset{Type: "socket", ID: "edge-02:tcp:5432", Host: "edge-02"}},
		{ID: "f-host", RuleID: "zt02.public_database", Severity: core.RiskHigh, Reachability: public,
			Asset: core.Asset{Type: "socket", ID: "web-01:tcp:6379", Host: "web-01"}},
	}
	facts := []core.Fact{
		hostFact("cloud.aws", "aws:491028374650", "cloud.iam_user", "s3-backup-legacy", map[string]any{"username": "s3-backup-legacy"}),
		hostFact("cloud.github_org", "github:acme-saas", "org.member", "bob", map[string]any{"login": "bob"}),
		hostFact("k8s.cluster", "k3s-eu-01", "k8s.pod", "prod/metrics", map[string]any{"privileged": true}),
		hostFact("cloudflare.exposure", "cloudflare:acme-saas", "cloudflare.dns_record", "ssh", map[string]any{"name": "ssh.acme-saas.example"}),
		// Seen from outside only: L0 recon proves nothing about files on edge-02.
		hostFact(core.CollectorTargetL0, "edge-02", "host.meta", "edge-02", map[string]any{"public_ip": "192.0.2.10"}),
		hostFact("probe", "edge-02", "host.socket", "443", map[string]any{"port": 443, "bind_address": "0.0.0.0", "process": "nginx", "vantage": core.VantageExternal}),
		hostFact("fixture", "web-01", "host.meta", "web-01", map[string]any{"os_id": "debian"}),
	}
	cands := RecommendTraps(findings, facts)
	if len(cands) == 0 {
		t.Fatal("no decoy for the inspected host")
	}
	for _, c := range cands {
		if c.TargetID != "web-01" || c.Host != "web-01" || c.Platform != "" {
			t.Fatalf("decoy recommended off the inspected host: %+v", c)
		}
	}
	if cands[0].Location != "/srv/app/.env.prod.bak" {
		t.Fatalf("unexpected placement: %+v", cands[0])
	}

	// Without an inspected host there is nothing to recommend.
	if cands := RecommendTraps(findings, facts[:len(facts)-1]); len(cands) != 0 {
		t.Fatalf("decoys recommended without an inspected host: %+v", cands)
	}
}

func windowsHostFacts() []core.Fact {
	return []core.Fact{
		hostFact("fixture", "win-01", "host.meta", "win-01", map[string]any{"platform": core.PlatformWindows, "os_id": "windows"}),
		hostFact("fixture", "win-01", "host.user", "svc-backup", map[string]any{"username": "svc-backup",
			"home": `C:\Users\svc-backup`, "sid": "S-1-5-21-3623811015-3361044348-30300820-1003", "groups": []any{"Administrators"}}),
		hostFact("fixture", "win-01", "host.user", "alice", map[string]any{"username": "alice",
			"home": `C:\Users\alice`, "sid": "S-1-5-21-3623811015-3361044348-30300820-1001"}),
		hostFact("fixture", "win-01", "host.user", "al", map[string]any{"username": "al",
			"home": `C:\Users\al`, "sid": "S-1-5-21-3623811015-3361044348-30300820-1009"}),
		hostFact("fixture", "win-01", "host.user", "j\u00fcrgen", map[string]any{"username": "j\u00fcrgen",
			"home": "C:\\Users\\j\u00fcrgen", "sid": "S-1-5-21-3623811015-3361044348-30300820-1010"}),
		hostFact("fixture", "win-01", "host.socket", "443", map[string]any{"port": 443, "bind_address": "0.0.0.0", "process": "nginx"}),
	}
}

func TestRecommendTraps_WindowsHost(t *testing.T) {
	findings := []core.Finding{
		{ID: "f-legacy", RuleID: "identity.legacy_account_naming", Module: "module-2-identity", Severity: core.RiskMedium,
			Asset:    core.Asset{Type: "user", ID: "win-01:user:svc-backup", Name: "svc-backup", Host: "win-01", Location: `C:\Users\svc-backup`},
			Evidence: map[string]any{"username": "svc-backup", "platform": "windows"}},
		// A non-ASCII account name is no Windows path KYUU writes to, so this finding places nothing.
		{ID: "f-umlaut", RuleID: "identity.orphan_ssh_key", Module: "module-2-identity", Severity: core.RiskHigh,
			Asset:    core.Asset{Type: "user", ID: "win-01:user:j\u00fcrgen", Name: "j\u00fcrgen", Host: "win-01"},
			Evidence: map[string]any{"username": "j\u00fcrgen"}},
		{ID: "f-aws", RuleID: "secrets.credential_file", Module: "module-2-secrets", Severity: core.RiskHigh,
			Asset: core.Asset{Type: "file", ID: "win-01:file:C:/Users/alice/.aws/credentials", Host: "win-01", Location: "C:/Users/alice/.aws/credentials"}},
		{ID: "f-git", RuleID: "secrets.credential_file", Module: "module-2-secrets", Severity: core.RiskHigh,
			Asset: core.Asset{Type: "file", ID: "win-01:file:C:/Users/alice/.aws/config", Host: "win-01"}},
		// "k:\" inside the asset ID is no drive path.
		{ID: "f-task", RuleID: "zt06.windows_user_writable_autostart", Severity: core.RiskHigh,
			Asset: core.Asset{Type: "autostart", ID: `win-01:task:\acme\nightlyreport`, Host: "win-01", Location: `\Acme\`}},
	}
	cands := RecommendTraps(findings, windowsHostFacts())
	if len(cands) != 2 {
		t.Fatalf("expected a .env and a runbook on win-01, got %+v", cands)
	}
	env, doc := cands[0], cands[1]
	if env.PluginID != PluginIDFakeEnv || env.Location != `C:\Users\svc-backup\.env.prod.bak` ||
		env.OwnerSID != "S-1-5-21-3623811015-3361044348-30300820-1003" {
		t.Fatalf("unexpected .env placement: %+v", env)
	}
	if doc.PluginID != PluginIDFakeOpsDoc || doc.Location != `C:\Users\alice\.aws\OPS-DB-RECOVERY.md` ||
		doc.OwnerSID != "S-1-5-21-3623811015-3361044348-30300820-1001" || strings.Join(doc.RelatedFindings, ",") != "f-aws,f-git" {
		t.Fatalf("unexpected runbook placement: %+v", doc)
	}
	for _, c := range cands {
		if c.TargetID != "win-01" || c.Platform != core.PlatformWindows {
			t.Fatalf("unexpected Windows candidate: %+v", c)
		}
		if err := validateWindowsTargetPath(c.Location); err != nil {
			t.Fatal(err)
		}
	}

	// A host with nothing but a public service gets the fallback under ProgramData, owned by no account.
	cands = RecommendTraps([]core.Finding{{ID: "f-rdp", RuleID: "zt02.public_rdp", Severity: core.RiskCritical,
		Reachability: core.Reachability{Level: core.ReachPublicInferred},
		Asset:        core.Asset{Type: "socket", ID: "win-01:tcp:3389", Host: "win-01", Location: "0.0.0.0:3389"}}}, windowsHostFacts())
	if len(cands) != 1 || cands[0].Location != `C:\ProgramData\App\.env.prod.bak` || cands[0].OwnerSID != "" || cands[0].Platform != core.PlatformWindows {
		t.Fatalf("unexpected fallback: %+v", cands)
	}
	for _, c := range cands {
		if c.PluginID == PluginIDProxyRoute {
			t.Fatalf("proxy route recommended for a Windows host: %+v", c)
		}
	}
}

func TestRecommendTraps_WindowsAutostartIsNoContainer(t *testing.T) {
	if windowsWritableAutostartRule != zerotrust.RuleZT06WindowsWritableAutorun {
		t.Fatalf("autostart rule %q, zerotrust has %q", windowsWritableAutostartRule, zerotrust.RuleZT06WindowsWritableAutorun)
	}
	autostart := func(id, binary string) core.Finding {
		return core.Finding{ID: id, RuleID: zerotrust.RuleZT06WindowsWritableAutorun, Severity: core.RiskHigh,
			Asset: core.Asset{Type: "autostart", ID: "win-01:service:" + id, Host: "win-01", Location: binary}}
	}
	credentials := core.Finding{ID: "f-cred", RuleID: "secrets.credential_file", Module: "module-2-secrets", Severity: core.RiskHigh,
		Asset: core.Asset{Type: "file", ID: "win-01:file:C:/Tools/sync/sync.ini", Host: "win-01", Location: `C:\Tools\sync\sync.ini`}}
	defender := core.Finding{ID: "f-defender", RuleID: zerotrust.RuleZT06WindowsDefenderOff, Severity: core.RiskHigh,
		Asset: core.Asset{Type: "service", ID: "win-01:service:windefend", Host: "win-01", Location: `C:\ProgramData\Microsoft\Windows Defender\MsMpEng.exe`}}
	for _, tc := range []struct {
		name     string
		findings []core.Finding
		location string
		reason   string
	}{
		{"autostart", []core.Finding{autostart("f-upd", `C:\Users\Public\VendorUpdater\updater.exe`), defender},
			`C:\Users\Public\VendorUpdater\OPS-DB-RECOVERY.md`, "Adjacent to a user-writable program that Windows starts automatically."},
		{"autostart with credentials", []core.Finding{autostart("f-sync", `C:\Tools\sync\sync.exe`), credentials},
			`C:\Tools\sync\OPS-DB-RECOVERY.md`, "Adjacent to plaintext credentials and a user-writable program that Windows starts automatically."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cands := RecommendTraps(tc.findings, windowsHostFacts())
			doc := candidateAt(cands, tc.location)
			if doc == nil || doc.PluginID != PluginIDFakeOpsDoc || doc.Reason != tc.reason || doc.Platform != core.PlatformWindows {
				t.Fatalf("runbook placement: %+v", cands)
			}
			for _, id := range doc.RelatedFindings {
				if id == defender.ID {
					t.Fatalf("Defender finding placed the runbook: %+v", doc)
				}
			}
			for _, c := range cands {
				if strings.Contains(c.Reason, "container") || strings.Contains(c.Reason, "Compose") {
					t.Fatalf("Windows placement reason: %+v", c)
				}
			}
		})
	}

	// On a Linux host ZT-06 still means privileged containers.
	linux := []core.Finding{{ID: "f-priv", RuleID: zerotrust.RuleZT06ContainerPrivilege, Severity: core.RiskCritical,
		Asset: core.Asset{Type: "compose", ID: "web-01:compose:/srv/stack/docker-compose.yml", Host: "web-01", Location: "/srv/stack/docker-compose.yml"}}}
	facts := []core.Fact{hostFact("fixture", "web-01", "host.meta", "web-01", map[string]any{"os_id": "debian"})}
	cands := RecommendTraps(linux, facts)
	if doc := candidateAt(cands, "/srv/stack/OPS-DB-RECOVERY.md"); doc == nil || doc.Reason != "Adjacent to Compose directory running privileged containers." {
		t.Fatalf("Linux runbook placement: %+v", cands)
	}
}

func candidateAt(cands []core.TrapCandidate, location string) *core.TrapCandidate {
	for i := range cands {
		if cands[i].Location == location {
			return &cands[i]
		}
	}
	return nil
}

func TestWindowsOwnerSIDMatchesWholeProfileDirectories(t *testing.T) {
	idx := indexFacts(windowsHostFacts(), nil)
	for loc, want := range map[string]string{
		`C:\Users\alice\.aws\OPS-DB-RECOVERY.md`: "S-1-5-21-3623811015-3361044348-30300820-1001",
		`c:\users\ALICE\x.txt`:                   "S-1-5-21-3623811015-3361044348-30300820-1001",
		`C:\Users\al\x.txt`:                      "S-1-5-21-3623811015-3361044348-30300820-1009",
		`C:\Users\alicex\x.txt`:                  "",
		`C:\Users\x.txt`:                         "",
		`C:\ProgramData\App\.env.prod.bak`:       "",
	} {
		if got := idx.windowsOwnerSID("win-01", loc); got != want {
			t.Errorf("owner of %s: %q, want %q", loc, got, want)
		}
	}
	if got := idx.windowsOwnerSID("win-02", `C:\Users\alice\x.txt`); got != "" {
		t.Errorf("owner on another host: %q", got)
	}
}

func TestResolveWindowsUserHome(t *testing.T) {
	idx := indexFacts(windowsHostFacts(), nil)
	for user, want := range map[string]string{
		"svc-backup": `C:\Users\svc-backup`,
		"bob":        `C:\Users\bob`,
		`ACME\bob`:   `C:\ProgramData\App`,
		"":           `C:\ProgramData\App`,
	} {
		if got := resolveWindowsUserHome("win-01", user, idx); got != want {
			t.Errorf("home of %q: %q, want %q", user, got, want)
		}
	}
}
