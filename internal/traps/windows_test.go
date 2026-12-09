package traps

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

const testOwnerSID = "S-1-5-21-3623811015-3361044348-30300820-1003"

func TestValidateWindowsTargetPath(t *testing.T) {
	for _, p := range []string{
		`C:\Users\svc-backup\.env.prod.bak`,
		`C:\ProgramData\App\OPS-DB-RECOVERY.md`,
		`d:\Program Files (x86)\Acme\config.yaml`,
		`C:\Users\alice\AppData\Roaming\x_y-z.(1).txt`,
		`C:\.env`,
	} {
		if err := validateWindowsTargetPath(p); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
	for _, tc := range []struct{ path, want string }{
		{`C:/Users/alice/.env`, "must be an absolute Windows path"},
		{`C:Users\alice\.env`, "must be an absolute Windows path"},
		{`\Users\alice\.env`, "must be an absolute Windows path"},
		{`/srv/app/.env`, "must be an absolute Windows path"},
		{`\\server\share\.env`, "must be an absolute Windows path"},
		{`\\?\C:\Users\alice\.env`, "must be an absolute Windows path"},
		{`\\.\PhysicalDrive0`, "must be an absolute Windows path"},
		{`1:\Users\alice\.env`, "must be an absolute Windows path"},
		{`C:\Users\alice\.env:hidden`, "may only use"},
		{`C:\Users\alice\.env::$DATA`, "may only use"},
		{`C:\Users\*\.env`, "may only use"},
		{`C:\Users\alice\?.env`, "may only use"},
		{`C:\Users\alice\a/b.env`, "may only use"},
		{"C:\\Users\\alice\\.env\r\n", "may only use"},
		{"C:\\Users\\alice\\\x00.env", "may only use"},
		{"C:\\Users\\alice\\\t.env", "may only use"},
		{`C:\Users\alice\'.env`, "may only use"},
		{`C:\Users\alice\".env`, "may only use"},
		{`C:\Users\alice\$env.txt`, "may only use"},
		{"C:\\Users\\alice\\`x.txt", "may only use"},
		{`C:\Users\alice\a;b.txt`, "may only use"},
		{"C:\\Users\\alic\u00e9\\.env", "may only use"},
		{"C:\\Users\\alice\\\u2019.env", "may only use"},
		{`C:\Users\..\Windows\win.ini`, "not canonical"},
		{`C:\Users\.\alice\.env`, "not canonical"},
		{`C:\Users\\alice\.env`, "not canonical"},
		{`C:\Users\alice\`, "not canonical"},
		{`C:\`, "not canonical"},
		{`C:\Users\alice\.env.`, "not canonical"},
		{`C:\Users\alice\.env `, "not canonical"},
		{`C:\Users\ alice\.env`, "not canonical"},
		{`C:\Users\alice\NUL`, "names a Windows device"},
		{`C:\Users\alice\con.txt`, "names a Windows device"},
		{`C:\Users\alice\COM1.env`, "names a Windows device"},
		{`C:\Users\alice\lpt9`, "names a Windows device"},
		{`C:\Windows\System32\drivers\etc\hosts`, "the Windows directory"},
		{`c:\windows\win.ini`, "the Windows directory"},
		{`C:\` + strings.Repeat("a", 240), "longer than"},
	} {
		err := validateWindowsTargetPath(tc.path)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: got %v, want an error containing %q", tc.path, err, tc.want)
		}
	}
}

func TestBundleFileRelPath(t *testing.T) {
	for in, want := range map[string]string{
		"/srv/app/.env.prod.bak":                "srv/app/.env.prod.bak",
		`C:\Users\svc-backup\.env.prod.bak`:     "C/Users/svc-backup/.env.prod.bak",
		`d:\Program Files (x86)\Acme\x.yaml`:    "D/Program Files (x86)/Acme/x.yaml",
		`C:\ProgramData\Ops\OPS-DB-RECOVERY.md`: "C/ProgramData/Ops/OPS-DB-RECOVERY.md",
	} {
		got, err := BundleFileRelPath(in)
		if err != nil || got != want {
			t.Errorf("BundleFileRelPath(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "/", "srv/app/.env", `C:\Users\..\x`, `\\server\share\x`} {
		if got, err := BundleFileRelPath(in); err == nil {
			t.Errorf("BundleFileRelPath(%q) = %q, want an error", in, got)
		}
	}
}

func TestPlugins_WindowsDefaultsAndProxyRoute(t *testing.T) {
	win := core.TrapSpec{TargetID: "win-01", CallbackURL: "https://canary.example.com", Platform: core.PlatformWindows}
	for plugin, want := range map[core.TrapPlugin]string{
		FakeEnvPlugin{}:    `C:\ProgramData\App\.env.prod.bak`,
		FakeOpsDocPlugin{}: `C:\ProgramData\Ops\OPS-DB-RECOVERY.md`,
	} {
		trap, files, err := plugin.Issue(win)
		if err != nil || len(files) != 1 || files[0].Path != want || trap.Location != want || trap.TargetID != "win-01" {
			t.Fatalf("%s on Windows: %+v %+v %v", plugin.ID(), trap, files, err)
		}
	}
	if _, _, err := (ProxyRoutePlugin{}).Issue(win); err == nil || !strings.Contains(err.Error(), "has no Windows variant") {
		t.Fatalf("proxy route on Windows: %v", err)
	}
	posix := win
	posix.Platform = ""
	posix.Location = `C:\Users\alice\.env`
	if _, _, err := (FakeEnvPlugin{}).Issue(posix); err == nil || !strings.Contains(err.Error(), "must be an absolute path") {
		t.Fatalf("Windows path on a POSIX host: %v", err)
	}
	win.Location = "/srv/app/.env.prod.bak"
	if _, _, err := (FakeEnvPlugin{}).Issue(win); err == nil || !strings.Contains(err.Error(), "absolute Windows path") {
		t.Fatalf("POSIX path on a Windows host: %v", err)
	}
	win.Platform = "macos"
	if _, _, err := (FakeEnvPlugin{}).Issue(win); err == nil {
		t.Fatal("unknown platform accepted")
	}
}

// windowsSpecs places a decoy .env in svc-backup's profile (owned by svc-backup) and a runbook in ProgramData.
func windowsSpecs(callbackURL string) []core.TrapSpec {
	return []core.TrapSpec{
		{PluginID: PluginIDFakeEnv, TargetID: "win-01", Host: "win-01", Location: `C:\Users\svc-backup\.env.prod.bak`,
			CallbackURL: callbackURL, Platform: core.PlatformWindows, OwnerSID: testOwnerSID},
		{PluginID: PluginIDFakeOpsDoc, TargetID: "win-01", Host: "win-01", Location: `C:\ProgramData\Ops\OPS-DB-RECOVERY.md`,
			CallbackURL: callbackURL, Platform: core.PlatformWindows},
	}
}

// psDataLineRe matches a line of base64 decoy content in deploy.ps1.
var psDataLineRe = regexp.MustCompile(`^    '[A-Za-z0-9+/=]+'$`)

// psCallRe matches a Set-KyuuDecoy call and captures its path, SHA-256, and grants.
var psCallRe = regexp.MustCompile(`^Set-KyuuDecoy -Path '([^']+)' -Sha256 '([0-9a-f]{64})' -Grant @\((.*)\) -Data \$data$`)

// decodePowerShellDeploy returns, per Set-KyuuDecoy call in deploy.ps1, the path, SHA-256, grants, and decoded content.
func decodePowerShellDeploy(t *testing.T, script string) []struct{ path, sha, grants, content string } {
	t.Helper()
	var out []struct{ path, sha, grants, content string }
	var data strings.Builder
	for _, line := range strings.Split(script, "\n") {
		switch {
		case line == "$data = @(":
			data.Reset()
		case psDataLineRe.MatchString(line):
			data.WriteString(strings.Trim(strings.TrimSpace(line), "'"))
		case strings.HasPrefix(line, "Set-KyuuDecoy "):
			m := psCallRe.FindStringSubmatch(line)
			if m == nil {
				t.Fatalf("unexpected Set-KyuuDecoy call: %s", line)
			}
			raw, err := base64.StdEncoding.DecodeString(data.String())
			if err != nil {
				t.Fatalf("decoy data for %s: %v", m[1], err)
			}
			out = append(out, struct{ path, sha, grants, content string }{m[1], m[2], m[3], string(raw)})
		}
	}
	return out
}

// psNonDataText is deploy.ps1 without its base64 content lines.
func psNonDataText(script string) string {
	var b strings.Builder
	for _, line := range strings.Split(script, "\n") {
		if !psDataLineRe.MatchString(line) {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// checkPowerShellScriptText checks what a generated script may hold: printable ASCII, no syntax newer than
// Windows PowerShell 5.1, no network commands, and icacls by command name.
func checkPowerShellScriptText(t *testing.T, name, script string) {
	t.Helper()
	for i := 0; i < len(script); i++ {
		if c := script[i]; c != '\n' && (c < 0x20 || c >= 0x7f) {
			t.Fatalf("%s holds byte %#x at %d", name, c, i)
		}
	}
	text := psNonDataText(script)
	for _, bad := range []string{
		"&&", "||", "??", "?.", "-Parallel", "Join-String", "-AsByteStream", "utf8NoBOM", "$IsWindows", "Get-Error",
		"Invoke-WebRequest", "Invoke-RestMethod", "iwr ", "irm ", "curl", "wget", "WebClient", "System.Net",
		"Start-BitsTransfer", "Test-NetConnection", "Resolve-DnsName", "nslookup", "Sockets", "icacls.exe",
		"Invoke-Expression", "iex ", "Start-Process", "DownloadString",
	} {
		if strings.Contains(text, bad) {
			t.Fatalf("%s holds %q:\n%s", name, bad, text)
		}
	}
	if !strings.HasPrefix(script, "#Requires -Version 5.1\n# KYUU passive decoy ") {
		t.Fatalf("%s header:\n%s", name, script)
	}
}

func TestPlanBundle_WindowsHostGetsPowerShellScripts(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	outDir := filepath.Join(t.TempDir(), "bundle")
	bundle, err := PlanBundle(ctx, PlanOptions{
		Store:         st,
		Specs:         windowsSpecs(""),
		CallbackURL:   "https://canary.example.com",
		ExistingFiles: map[string]string{`C:\ProgramData\Ops\OPS-DB-RECOVERY.md`: "# Old runbook\nRUNBOOK_MARKER=1\n"},
		OutputDir:     outDir,
		Now:           time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("PlanBundle: %v", err)
	}
	if bundle.Platform != core.PlatformWindows || len(bundle.Hosts) != 0 || len(bundle.Files) != 2 {
		t.Fatalf("unexpected bundle: platform %q, %d hosts, %d files", bundle.Platform, len(bundle.Hosts), len(bundle.Files))
	}
	if bundle.Files[0].OwnerSID != testOwnerSID || bundle.Files[1].OwnerSID != "" {
		t.Fatalf("owner SIDs: %q %q", bundle.Files[0].OwnerSID, bundle.Files[1].OwnerSID)
	}
	for _, tr := range bundle.Traps {
		if tr.TargetID != "win-01" || tr.Host != "win-01" {
			t.Fatalf("trap attributed to %q/%q", tr.TargetID, tr.Host)
		}
	}

	checkPowerShellScriptText(t, "deploy.ps1", bundle.DeployScript)
	checkPowerShellScriptText(t, "rollback.ps1", bundle.RollbackScript)
	calls := decodePowerShellDeploy(t, bundle.DeployScript)
	if len(calls) != 2 {
		t.Fatalf("deploy.ps1 places %d decoys", len(calls))
	}
	wantGrants := []string{
		"'*S-1-5-18:(F)', '*S-1-5-32-544:(F)', '*" + testOwnerSID + ":(R,W)'",
		"'*S-1-5-18:(F)', '*S-1-5-32-544:(F)'",
	}
	for i, c := range calls {
		f := bundle.Files[i]
		sum := sha256.Sum256([]byte(c.content))
		if c.path != f.Path || c.content != deployedContent(f) || c.sha != hex.EncodeToString(sum[:]) || c.grants != wantGrants[i] {
			t.Fatalf("deploy.ps1 call %d: path %q grants %s, content matches %v", i, c.path, c.grants, c.content == deployedContent(f))
		}
		// The decoy values reach the script as base64 only.
		for _, line := range strings.Split(f.Content, "\n") {
			if len(line) > 12 && strings.Contains(bundle.DeployScript, line) {
				t.Fatalf("deploy.ps1 holds decoy plaintext %q", line)
			}
		}
	}
	if got := strings.Count(bundle.RollbackScript, "\nRestore-KyuuDecoy "); got != 2 ||
		strings.Index(bundle.RollbackScript, `C:\ProgramData\Ops\OPS-DB-RECOVERY.md`) > strings.Index(bundle.RollbackScript, `C:\Users\svc-backup\.env.prod.bak`) {
		t.Fatalf("rollback.ps1 restores %d decoys in the wrong order:\n%s", got, bundle.RollbackScript)
	}

	// The plaintext stays reviewable in the diff preview, with the existing file it replaces.
	for _, want := range []string{
		"--- /dev/null\n+++ b/C/Users/svc-backup/.env.prod.bak\n",
		"--- a/C/ProgramData/Ops/OPS-DB-RECOVERY.md\n+++ b/C/ProgramData/Ops/OPS-DB-RECOVERY.md\n",
		"-RUNBOOK_MARKER=1\n",
		"+APP_ENV=production\n",
	} {
		if !strings.Contains(bundle.DiffPreview, want) {
			t.Fatalf("diff preview lacks %q:\n%s", want, bundle.DiffPreview)
		}
	}

	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != "deploy.ps1,diff.patch,manifest.json,rollback.ps1" {
		t.Fatalf("bundle top level: %v", names)
	}
	for name, want := range map[string]string{"deploy.ps1": bundle.DeployScript, "rollback.ps1": bundle.RollbackScript, "diff.patch": bundle.DiffPreview} {
		if got, err := os.ReadFile(filepath.Join(outDir, name)); err != nil || string(got) != want {
			t.Fatalf("%s does not match the bundle (err=%v)", name, err)
		}
	}
	stored, err := st.ListTraps(ctx, "", true)
	if err != nil || len(stored) != 2 || stored[0].TargetID != "win-01" || stored[1].TargetID != "win-01" {
		t.Fatalf("stored traps: %+v (err=%v)", stored, err)
	}
}

func TestPlanBundle_WindowsAndPOSIXHostsInOneBundle(t *testing.T) {
	specs := append(windowsSpecs(""), core.TrapSpec{PluginID: PluginIDFakeEnv, TargetID: "web-a", Location: "/srv/app/.env.prod.bak"})
	outDir := filepath.Join(t.TempDir(), "bundle")
	bundle, err := PlanBundle(context.Background(), PlanOptions{Specs: specs, CallbackURL: "https://canary.example.com", OutputDir: outDir})
	if err != nil {
		t.Fatalf("PlanBundle: %v", err)
	}
	if bundle.Platform != "" || len(bundle.Hosts) != 2 || bundle.Hosts[0].Platform != core.PlatformWindows || bundle.Hosts[1].Platform != "" {
		t.Fatalf("unexpected host parts: %+v", bundle.Hosts)
	}
	win, web := bundle.Hosts[0], bundle.Hosts[1]
	checkPowerShellScriptText(t, "win-01/deploy.ps1", win.DeployScript)
	if !strings.HasPrefix(web.DeployScript, "#!/bin/sh\n") || strings.Contains(web.DeployScript, "Set-KyuuDecoy") {
		t.Fatalf("web-a/deploy.sh:\n%s", web.DeployScript)
	}
	for dir, want := range map[string][]string{
		"win-01": {"deploy.ps1", "diff.patch", "files", "rollback.ps1"},
		"web-a":  {"deploy.sh", "diff.patch", "files", "rollback.sh"},
	} {
		entries, err := os.ReadDir(filepath.Join(outDir, dir))
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		if strings.Join(names, ",") != strings.Join(want, ",") {
			t.Fatalf("%s holds %v, want %v", dir, names, want)
		}
	}
	for _, name := range []string{"deploy.sh", "rollback.sh"} {
		if out, err := exec.Command("sh", "-n", filepath.Join(outDir, "web-a", name)).CombinedOutput(); err != nil {
			t.Fatalf("sh -n web-a/%s: %v\n%s", name, err, out)
		}
	}
	for _, f := range win.Files {
		rel, err := BundleFileRelPath(f.Path)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(filepath.Join(outDir, "win-01", "files", filepath.FromSlash(rel))); err != nil || string(got) != f.Content {
			t.Fatalf("win-01/files/%s: %v", rel, err)
		}
	}
	if _, err := os.Stat(filepath.Join(outDir, "web-a", "files", "C")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("web-a/files holds Windows decoys: %v", err)
	}
}

func TestPlanBundle_DecoyPathChecks(t *testing.T) {
	cb := "https://canary.example.com"
	cases := []struct {
		name    string
		specs   []core.TrapSpec
		wantErr string
	}{
		{"dot component", []core.TrapSpec{{PluginID: PluginIDFakeEnv, TargetID: "web-a", Location: "/srv/app/./.env.prod.bak"}}, "not canonical"},
		{"double slash", []core.TrapSpec{{PluginID: PluginIDFakeEnv, TargetID: "web-a", Location: "/srv//app/.env.prod.bak"}}, "not canonical"},
		{"parent component", []core.TrapSpec{{PluginID: PluginIDFakeEnv, TargetID: "web-a", Location: "/srv/x/../app/.env.prod.bak"}}, "not canonical"},
		{"trailing slash", []core.TrapSpec{{PluginID: PluginIDFakeOpsDoc, TargetID: "web-a", Location: "/srv/app/OPS-DB-RECOVERY.md/"}}, "not canonical"},
		{"same POSIX path", []core.TrapSpec{
			{PluginID: PluginIDFakeEnv, TargetID: "web-a", Location: "/srv/app/.env.prod.bak"},
			{PluginID: PluginIDFakeOpsDoc, TargetID: "web-a", Location: "/srv/app/.env.prod.bak"},
		}, `duplicate target file path "/srv/app/.env.prod.bak"`},
		{"Windows path in another case", []core.TrapSpec{
			{PluginID: PluginIDFakeEnv, TargetID: "win-01", Location: `C:\Users\Alice\.env.prod.bak`, Platform: core.PlatformWindows},
			{PluginID: PluginIDFakeOpsDoc, TargetID: "win-01", Location: `c:\users\alice\.ENV.prod.bak`, Platform: core.PlatformWindows},
		}, "duplicate target file path"},
		{"Windows path not canonical", []core.TrapSpec{{PluginID: PluginIDFakeEnv, TargetID: "win-01", Location: `C:\Users\alice\..\bob\.env`, Platform: core.PlatformWindows}}, "not canonical"},
		{"Windows stream", []core.TrapSpec{{PluginID: PluginIDFakeEnv, TargetID: "win-01", Location: `C:\Users\alice\.env:x`, Platform: core.PlatformWindows}}, "may only use"},
		{"mixed platforms on one host", []core.TrapSpec{
			{PluginID: PluginIDFakeEnv, TargetID: "win-01", Location: `C:\Users\alice\.env.prod.bak`, Platform: core.PlatformWindows},
			{PluginID: PluginIDFakeOpsDoc, TargetID: "win-01", Location: "/srv/app/OPS-DB-RECOVERY.md"},
		}, "both Windows and POSIX decoys"},
		{"owner SID on POSIX", []core.TrapSpec{{PluginID: PluginIDFakeEnv, TargetID: "web-a", Location: "/srv/app/.env.prod.bak", OwnerSID: testOwnerSID}}, "needs a Windows host"},
		{"owner SID malformed", []core.TrapSpec{{PluginID: PluginIDFakeEnv, TargetID: "win-01", Location: `C:\Users\alice\.env.prod.bak`, Platform: core.PlatformWindows, OwnerSID: "S-1-5-21-x:(F)"}}, "is not a Windows SID"},
		{"owner SID as name", []core.TrapSpec{{PluginID: PluginIDFakeEnv, TargetID: "win-01", Location: `C:\Users\alice\.env.prod.bak`, Platform: core.PlatformWindows, OwnerSID: "alice"}}, "is not a Windows SID"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			outDir := filepath.Join(t.TempDir(), "bundle")
			_, err := PlanBundle(context.Background(), PlanOptions{Specs: tc.specs, CallbackURL: cb, OutputDir: outDir})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
			if _, err := os.Stat(outDir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a refused bundle wrote %s: %v", outDir, err)
			}
		})
	}

	// The same Windows path on two hosts is two decoys.
	bundle, err := PlanBundle(context.Background(), PlanOptions{Specs: []core.TrapSpec{
		{PluginID: PluginIDFakeEnv, TargetID: "win-01", Location: `C:\Users\alice\.env.prod.bak`, Platform: core.PlatformWindows},
		{PluginID: PluginIDFakeEnv, TargetID: "win-02", Location: `C:\USERS\ALICE\.env.prod.bak`, Platform: core.PlatformWindows},
	}, CallbackURL: cb})
	if err != nil || len(bundle.Hosts) != 2 {
		t.Fatalf("same Windows path on two hosts: %v", err)
	}
}

// PowerShell has many quoting forms; none of them may let decoy content out of its base64 string.
func TestPowerShellScriptsCarryAnyContentAsData(t *testing.T) {
	content := "A='@\nB=\"@\n'@\n\"@\n$(Remove-Item -Recurse C:\\)\n`n`$x\n#>\r\nquote ' \u2019 \u201c\ncaf\u00e9 \u4e2d\x00\x7f"
	files := []core.TrapBundleFile{
		{Path: `C:\ProgramData\App\.env.prod.bak`, Mode: "0600", Content: content, OwnerSID: testOwnerSID},
		{Path: `C:\ProgramData\App\empty.txt`, Mode: "0600", Content: ""},
	}
	deploy, err := buildPowerShellDeployScript("bundle_0000000000000000", files)
	if err != nil {
		t.Fatal(err)
	}
	rollback, err := buildPowerShellRollbackScript("bundle_0000000000000000", files)
	if err != nil {
		t.Fatal(err)
	}
	checkPowerShellScriptText(t, "deploy.ps1", deploy)
	checkPowerShellScriptText(t, "rollback.ps1", rollback)
	for _, frag := range []string{"Remove-Item", "'@", "\"@", "#>"} {
		if strings.Contains(psNonDataText(deploy), frag) {
			t.Fatalf("deploy.ps1 holds %q outside its data", frag)
		}
	}
	calls := decodePowerShellDeploy(t, deploy)
	if len(calls) != 2 || calls[0].content != content+"\n" || calls[1].content != "\n" {
		t.Fatalf("decoded content: %+v", calls)
	}

	// Paths outside the accepted characters and malformed owner SIDs never reach a script.
	for _, f := range []core.TrapBundleFile{
		{Path: `C:\ProgramData\App\it's.txt`},
		{Path: "/srv/app/.env"},
		{Path: `C:\ProgramData\App\x.txt`, OwnerSID: "S-1-5-21-1'; Remove-Item C:\\ -Recurse; '"},
	} {
		if _, err := buildPowerShellDeployScript("bundle_0000000000000000", []core.TrapBundleFile{f}); err == nil {
			t.Fatalf("deploy.ps1 accepted %+v", f)
		}
	}
	if _, err := buildPowerShellDeployScript("bundle_0000000000000000\u2019; Remove-Item", files); err != nil {
		t.Fatalf("label: %v", err)
	}
}

func TestPlanBundle_WindowsDecoyUseIsAttributedToTheWindowsHost(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rec, err := NewReceiver(ReceiverConfig{Store: st, HMACSecret: []byte("kyuu-test-hmac-secret-32-bytes-ok")})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rec)
	defer srv.Close()
	ledger, err := security.OpenLedger(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}

	specs := append(windowsSpecs(srv.URL), core.TrapSpec{PluginID: PluginIDFakeEnv, TargetID: "web-a", Location: "/srv/app/.env.prod.bak", CallbackURL: srv.URL})
	bundle, err := PlanBundle(ctx, PlanOptions{Store: st, Ledger: ledger, Specs: specs})
	if err != nil {
		t.Fatalf("PlanBundle: %v", err)
	}
	if len(bundle.Hosts) != 2 || bundle.Hosts[0].ID != "win-01" {
		t.Fatalf("unexpected hosts: %+v", bundle.Hosts)
	}
	// Use the decoy credential an intruder would read from the .env deploy.ps1 writes on win-01.
	calls := decodePowerShellDeploy(t, bundle.Hosts[0].DeployScript)
	if len(calls) != 2 || calls[0].path != `C:\Users\svc-backup\.env.prod.bak` {
		t.Fatalf("win-01/deploy.ps1 calls: %+v", calls)
	}
	endpoint, key := envFileValue(calls[0].content, "INTERNAL_VAULT_ENDPOINT"), envFileValue(calls[0].content, "INTERNAL_VAULT_API_KEY")
	if !strings.HasPrefix(endpoint, srv.URL+"/") || key == "" {
		t.Fatal("win-01 decoy .env has no usable endpoint or key")
	}
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	alerts := rec.ActiveIntrusions()
	if len(alerts) != 1 || alerts[0].Trap.TargetID != "win-01" || alerts[0].Title != "Decoy used · win-01" {
		t.Fatalf("decoy used on win-01: %+v", alerts)
	}
	c, ok := containment.CandidateFromIntrusion(alerts[0], containment.CandidateContext{})
	if !ok || c.TargetID != "win-01" {
		t.Fatalf("containment for a decoy used on win-01: ok=%v %+v", ok, c)
	}
	entries, err := ledger.List()
	if err != nil || len(entries) != 1 || entries[0].Target != "win-01,web-a" ||
		!strings.Contains(entries[0].Details["locations"], `C:\Users\svc-backup\.env.prod.bak`) {
		t.Fatalf("ledger: %+v (err=%v)", entries, err)
	}
	raw, err := json.Marshal(bundle)
	if err != nil || !strings.Contains(string(raw), `"platform":"windows"`) {
		t.Fatalf("bundle JSON lacks the host platform: %v", err)
	}
}
