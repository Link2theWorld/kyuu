package collectors

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
)

const (
	windowsFixtureRoot   = "../../demo/windows_fixtures/win-01"
	windowsCollectorPath = "../../scripts/kyuu-windows-collect.ps1"
)

// renderWindowsFixture is the Go reference for `kyuu-windows-collect.ps1 -FixtureRoot root`:
// kyuu-fixture/*.tsv replayed as records and the Users tree scanned with
// internal/secrets/credfile. The committed collector_output.txt is its output, and the
// pwsh parity test compares the script against it.
func renderWindowsFixture(root string) (string, error) {
	var b strings.Builder
	line := func(s string) {
		b.WriteString(s)
		b.WriteByte('\n')
	}
	record := func(tag string, fields ...string) {
		parts := make([]string, 0, len(fields)+1)
		parts = append(parts, tag)
		for _, f := range fields {
			parts = append(parts, encodeWinField(f))
		}
		line(strings.Join(parts, "|"))
	}

	line(winMarkerMeta)
	line("format=" + encodeWinField(WindowsOutputFormat))
	line("mode=fixture")
	meta, err := readFixtureTSV(root, "meta")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	for _, r := range meta {
		if len(r) < 2 || r[0] == "format" || r[0] == "mode" || !isWindowsToken(r[0]) {
			continue
		}
		line(r[0] + "=" + encodeWinField(r[1]))
	}

	for _, name := range WindowsSections {
		line(winMarkerSection + name + "===")
		state, detail := "ok", ""
		if name == WinSectionCredentials {
			if err := renderFixtureCredentials(root, record); err != nil {
				return "", err
			}
		} else {
			recs, err := readFixtureTSV(root, name)
			switch {
			case errors.Is(err, os.ErrNotExist):
				state, detail = "unavailable", "fixture"
			case err != nil:
				return "", err
			}
			for _, r := range recs {
				if !isWindowsToken(r[0]) {
					continue
				}
				// Trailing empty fields are dropped, so trimming trailing tabs leaves a record unchanged.
				for len(r) > 1 && r[len(r)-1] == "" {
					r = r[:len(r)-1]
				}
				if r[0] == "status" {
					if len(r) >= 2 && isWindowsToken(r[1]) {
						state = r[1]
						if len(r) >= 3 {
							detail = r[2]
						}
					}
					continue
				}
				record(r[0], r[1:]...)
			}
		}
		record("status", state, detail)
	}
	line(winMarkerEnd)
	return b.String(), nil
}

// readFixtureTSV mirrors Read-KyuuFixtureRecords: UTF-8 (BOM dropped), LF lines with
// trailing CRs removed, blank and "#" lines skipped, fields split on tabs.
func readFixtureTSV(root, name string) ([][]string, error) {
	raw, err := os.ReadFile(filepath.Join(root, "kyuu-fixture", name+".tsv"))
	if err != nil {
		return nil, err
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	var out [][]string
	for _, l := range strings.Split(string(raw), "\n") {
		l = strings.TrimRight(l, "\r")
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		out = append(out, strings.Split(l, "\t"))
	}
	return out, nil
}

// encodeWinField mirrors ConvertTo-KyuuField: at most 1024 UTF-16 code units, then UTF-8
// bytes outside 0x21-0x7E, "%" and "|" percent-encoded.
func encodeWinField(s string) string {
	u := utf16.Encode([]rune(s))
	if len(u) > 1024 {
		s = string(utf16.Decode(u[:1024]))
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x21 && c <= 0x7E && c != '%' && c != '|' {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

// renderFixtureCredentials mirrors Write-KyuuCredentialFiles in fixture mode.
func renderFixtureCredentials(root string, record func(string, ...string)) error {
	record("scan", "fixture")
	acls := make(map[string][2]string)
	recs, err := readFixtureTSV(root, "win_credential_acl")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, r := range recs {
		if len(r) >= 4 && r[0] == "acl" {
			acls[r[1]] = [2]string{r[2], r[3]}
		}
	}
	w := &fixtureCredWalker{root: root, acls: acls, record: record}
	usersDir := filepath.Join(root, "Users")
	count := 0
	for _, h := range fixtureGlob(usersDir, "", "") {
		real := filepath.Join(usersDir, h)
		if !isPlainDir(real) {
			continue
		}
		count++
		if count > credfile.MaxHomes {
			break
		}
		w.home(real, h, "")
	}
	return nil
}

type fixtureCredWalker struct {
	root   string
	acls   map[string][2]string
	record func(string, ...string)
	nfiles int
}

func (w *fixtureCredWalker) home(realHome, user, sid string) {
	rootTrim := strings.TrimRight(w.root, `\/`)
	disp := "C:" + strings.ReplaceAll(realHome[len(rootTrim):], `\`, "/")
	for _, c := range credfile.WindowsHomeCatalog() {
		w.file(realHome, disp, c[2], c[0], c[1], user, sid, nil)
	}
	for _, m := range fixtureGlob(filepath.Join(realHome, ".oci"), "", ".pem") {
		w.file(realHome, disp, ".oci/"+m, credfile.ClassOCIAPIKey, credfile.ModePEM, user, sid, nil)
	}
	for _, m := range fixtureGlob(filepath.Join(realHome, ".ssh"), "id_", "") {
		if strings.HasSuffix(m, ".pub") {
			continue
		}
		w.file(realHome, disp, ".ssh/"+m, credfile.ClassSSHPrivateKey, credfile.ModePEM, user, sid, nil)
	}
	for _, sub := range []string{"", "litellm", ".litellm"} {
		dirReal := realHome
		if sub != "" {
			dirReal = filepath.Join(realHome, sub)
			if !isPlainDir(dirReal) {
				continue
			}
		}
		for _, g := range credfile.GatewayFileNames() {
			rel := g
			if sub != "" {
				rel = sub + "/" + g
			}
			real := filepath.Join(dirReal, g)
			if !isPlainFile(real) {
				continue
			}
			content, err := readFixtureBounded(real)
			if err != nil || !credfile.IsGatewayConfig(content) {
				continue
			}
			w.file(realHome, disp, rel, credfile.ClassLLMGateway, credfile.ModeKV, user, sid, content)
		}
	}
}

func (w *fixtureCredWalker) file(realBase, dispBase, rel, class, mode, user, sid string, preloaded []byte) {
	if w.nfiles >= credfile.MaxFiles {
		return
	}
	disp := dispBase + "/" + rel
	for _, c := range disp {
		if c < 32 || c == 127 {
			return
		}
	}
	real := filepath.Join(realBase, filepath.FromSlash(rel))
	info, err := os.Stat(real)
	if err != nil || info.IsDir() {
		return
	}
	p := realBase
	for _, c := range strings.Split(rel, "/") {
		if c == "" {
			continue
		}
		p = filepath.Join(p, c)
		if li, err := os.Lstat(p); err != nil || li.Mode()&os.ModeSymlink != 0 {
			return
		}
	}
	content := preloaded
	if content == nil {
		if content, err = readFixtureBounded(real); err != nil {
			return
		}
	}
	w.nfiles++
	size := info.Size()
	w.record("file", disp, class, user, sid, strconv.FormatInt(size, 10), "0")
	if size > credfile.MaxParseBytes {
		w.record("trunc", disp)
	}
	for _, e := range credfile.Analyze(mode, content) {
		w.record("entry", disp, strconv.Itoa(e.Line), e.Status, e.ValueKind, e.KeyName, e.Fingerprint)
	}
	if a, ok := w.acls[disp]; ok {
		w.record("acl", disp, a[0], a[1])
	}
	w.record("end", disp)
}

// fixtureGlob mirrors Get-KyuuGlob: entry names without a leading dot, filtered by prefix
// and suffix, in ordinal order.
func fixtureGlob(dir, prefix, suffix string) []string {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		n := e.Name()
		if strings.HasPrefix(n, ".") || !strings.HasPrefix(n, prefix) || !strings.HasSuffix(n, suffix) {
			continue
		}
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func isPlainDir(p string) bool {
	li, err := os.Lstat(p)
	return err == nil && li.IsDir()
}

func isPlainFile(p string) bool {
	li, err := os.Lstat(p)
	return err == nil && li.Mode().IsRegular()
}

func readFixtureBounded(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, credfile.MaxParseBytes))
}

func TestWindowsFixtureOutputInSync(t *testing.T) {
	got, err := renderWindowsFixture(windowsFixtureRoot)
	if err != nil {
		t.Fatalf("render fixture: %v", err)
	}
	outPath := filepath.Join(windowsFixtureRoot, "collector_output.txt")
	if os.Getenv("KYUU_UPDATE_WINDOWS_FIXTURE") == "1" {
		if err := os.WriteFile(outPath, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read %s: %v (regenerate with KYUU_UPDATE_WINDOWS_FIXTURE=1)", outPath, err)
	}
	if string(want) != got {
		t.Fatalf("%s is out of date; regenerate with KYUU_UPDATE_WINDOWS_FIXTURE=1 go test ./internal/collectors -run TestWindowsFixtureOutputInSync\n%s",
			outPath, firstDiff(string(want), got))
	}
}

func TestWindowsFixtureFacts(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(windowsFixtureRoot, "collector_output.txt"))
	if err != nil {
		t.Fatal(err)
	}
	target := core.TargetConfig{ID: "win-01", Type: core.TargetTypeFixture}
	facts, err := ParseCollectorOutput("fixture", target, string(raw))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	byKind := make(map[string][]core.Fact)
	for _, f := range facts {
		if f.TargetID != "win-01" {
			t.Fatalf("fact %s/%s target %q", f.Kind, f.Key, f.TargetID)
		}
		byKind[f.Kind] = append(byKind[f.Kind], f)
	}
	for kind, n := range map[string]int{
		FactHostMeta:               1,
		FactHostUser:               8,
		FactWindowsLocalGroup:      2,
		FactHostSocket:             11,
		FactHostPackage:            7,
		FactWindowsFirewallProfile: 3,
		FactWindowsFirewallRule:    8,
		FactWindowsRDP:             1,
		FactWindowsSMB:             1,
		FactWindowsWinRM:           1,
		FactWindowsDefender:        1,
		FactWindowsService:         9,
		FactWindowsScheduledTask:   3,
		FactWindowsCollection:      1,
		"secret.credential_file":   6,
	} {
		if got := len(byKind[kind]); got != n {
			t.Errorf("%s: got %d facts, want %d", kind, got, n)
		}
	}

	meta := byKind[FactHostMeta][0].Data
	if meta["os_id"] != "windows" || meta["platform"] != "windows" || meta["hostname"] != "KESTREL-01" || meta["product_type"] != "server" {
		t.Errorf("host.meta = %v", meta)
	}

	sockets := make(map[string]map[string]any)
	for _, f := range byKind[FactHostSocket] {
		sockets[f.Key] = f.Data
	}
	for key, want := range map[string]struct {
		service string
		allowed any
		basis   string
	}{
		"tcp:0.0.0.0:3389:svchost":     {"rdp", true, "rule"},
		"udp:0.0.0.0:3389:svchost":     {"rdp", true, "rule"},
		"tcp:0.0.0.0:445:system":       {"smb", false, "remote_restricted"},
		"tcp:0.0.0.0:5985:system":      {"winrm", false, "remote_restricted"},
		"tcp:0.0.0.0:22:sshd":          {"ssh", true, "rule"},
		"tcp:0.0.0.0:11434:ollama":     {"ollama", true, "rule"},
		"tcp:0.0.0.0:49664:lsass":      {"", false, "default_block"},
		"tcp:0.0.0.0:135:svchost":      {"", false, "default_block"},
		"tcp:127.0.0.1:1234:lm studio": {"lm-studio", nil, ""},
	} {
		d, ok := sockets[key]
		if !ok {
			t.Errorf("missing socket %s (have %v)", key, sortedMapKeys(sockets))
			continue
		}
		if d["service"] != want.service {
			t.Errorf("%s service = %v, want %q", key, d["service"], want.service)
		}
		if d["firewall_allowed"] != want.allowed {
			t.Errorf("%s firewall_allowed = %v, want %v", key, d["firewall_allowed"], want.allowed)
		}
		if want.basis != "" && d["firewall_basis"] != want.basis {
			t.Errorf("%s firewall_basis = %v, want %q", key, d["firewall_basis"], want.basis)
		}
		if _, isInt := d["port"].(int); !isInt {
			t.Errorf("%s port type %T", key, d["port"])
		}
	}

	pkgs := make(map[string]map[string]any)
	for _, f := range byKind[FactHostPackage] {
		pkgs[f.Data["name"].(string)] = f.Data
	}
	if p := pkgs["Ollama"]; p == nil || p["running"] != true || p["listening_port"] != 11434 || p["manager"] != "windows" || p["ecosystem"] != "" {
		t.Errorf("Ollama package = %v", p)
	}
	if p := pkgs["LM Studio"]; p == nil || p["running"] != true || p["listening_port"] != 1234 {
		t.Errorf("LM Studio package = %v", p)
	}
	if _, ok := pkgs["Microsoft Update Health Tools"]; ok {
		t.Error("system component listed as package")
	}

	users := make(map[string]map[string]any)
	for _, f := range byKind[FactHostUser] {
		users[f.Key] = f.Data
	}
	if u := users["svc-backup"]; u == nil || u["uid"] != 1003 || u["blank_pw_allowed"] != true || u["inactive_days"] != 190 ||
		!containsString(u["groups"].([]string), "Administrators") {
		t.Errorf("svc-backup = %v", u)
	}
	if u := users["Guest"]; u == nil || u["interactive_shell"] != false || u["last_login_at"] != nil {
		t.Errorf("Guest = %v", u)
	}

	one := func(kind string) map[string]any { return byKind[kind][0].Data }
	if rdp := one(FactWindowsRDP); rdp["enabled"] != true || rdp["nla_required"] != false || rdp["listening"] != true {
		t.Errorf("windows.rdp = %v", rdp)
	}
	if smb := one(FactWindowsSMB); smb["smb1_enabled"] != true || smb["smb1_basis"] != "server_configuration" || smb["signing_required"] != false {
		t.Errorf("windows.smb = %v", smb)
	}
	if winrm := one(FactWindowsWinRM); winrm["basic_auth"] != false || winrm["allow_unencrypted"] != false || winrm["listener_count"] != 1 {
		t.Errorf("windows.winrm = %v", winrm)
	}
	if d := one(FactWindowsDefender); d["installed"] != true || d["realtime_enabled"] != false || d["exclusion_path_count"] != 1 {
		t.Errorf("windows.defender = %v", d)
	}
	coll := one(FactWindowsCollection)
	if coll["complete"] != true || coll["mode"] != "fixture" || len(coll["missing_sections"].([]string)) != 0 {
		t.Errorf("windows.collection = %v", coll)
	}
	// Two ACLs of win-01 could not be read; every other section is complete.
	sections, _ := coll["sections"].([]any)
	if len(sections) != len(WindowsSections) {
		t.Fatalf("windows.collection sections = %v", coll["sections"])
	}
	for _, raw := range sections {
		s, _ := raw.(map[string]any)
		want := "ok"
		if s["name"] == WinSectionACL {
			want = "partial"
		}
		if s["state"] != want {
			t.Errorf("section %v = %v %v, want %s", s["name"], s["state"], s["detail"], want)
		}
	}

	services := make(map[string]map[string]any)
	for _, f := range byKind[FactWindowsService] {
		services[f.Key] = f.Data
	}
	acme := services["acmesyncagent"]
	if acme == nil || acme["user_writable"] != true || acme["run_as_privileged"] != true ||
		!containsString(acme["writable_by"].([]string), "Users") || !containsString(acme["writable_basis"].([]string), "binary_replaceable") {
		t.Errorf("AcmeSyncAgent = %v", acme)
	}
	if cl, _ := acme["command_line"].(string); strings.Contains(cl, "placeholder-not-a-key") || !strings.Contains(cl, "[REDACTED]") {
		t.Errorf("service command line not redacted: %q", cl)
	}
	if v := services["vendorupdater"]; v == nil || v["user_writable"] != true || !reflectEqualStrings(v["writable_basis"].([]string), []string{"path_heuristic"}) || v["acl_checked"] != false {
		t.Errorf("VendorUpdater = %v", v)
	}
	if v := services["backupagentlegacy"]; v == nil || v["user_writable"] != true || !containsString(v["writable_basis"].([]string), "binary_missing") {
		t.Errorf("BackupAgentLegacy = %v", v)
	}
	for _, name := range []string{"lanmanserver", "sshd", "termservice", "windefend", "winrm", "mpssvc"} {
		if s := services[name]; s == nil || s["user_writable"] != false {
			t.Errorf("%s user_writable = %v", name, s)
		}
	}

	tasks := make(map[string]map[string]any)
	for _, f := range byKind[FactWindowsScheduledTask] {
		tasks[f.Data["task_name"].(string)] = f.Data
	}
	if n := tasks["NightlyReport"]; n == nil || n["user_writable"] != true || !reflectEqualStrings(n["writable_by"].([]string), []string{"bob"}) ||
		!reflectEqualStrings(n["writable_basis"].([]string), []string{"payload_writable"}) {
		t.Errorf("NightlyReport = %v", n)
	} else if acts, _ := n["actions"].([]any); len(acts) != 1 || strings.Contains(fmt.Sprint(acts[0]), "placeholder-value") {
		t.Errorf("task actions = %v", n["actions"])
	}
	if u := tasks["UserSync"]; u == nil || u["user_writable"] != false {
		t.Errorf("UserSync = %v", u)
	}
	if w := tasks["WinSAT2"]; w == nil || w["user_writable"] != true || !reflectEqualStrings(w["writable_by"].([]string), []string{"INTERACTIVE"}) {
		t.Errorf("WinSAT2 = %v", w)
	}

	creds := make(map[string]map[string]any)
	for _, f := range byKind["secret.credential_file"] {
		creds[f.Key] = f.Data
	}
	aws := creds["C:/Users/alice/.aws/credentials"]
	if aws == nil || aws["mode"] != "0600" || aws["uid"] != 1001 || aws["home_user"] != "alice" || aws["inline_count"] != 1 || aws["acl_checked"] != true {
		t.Errorf("aws credentials = %v", aws)
	}
	if gw := creds["C:/Users/alice/litellm/config.yaml"]; gw == nil || gw["mode"] != "0604" || gw["world_readable"] != true || gw["file_class"] != "llm_gateway_config" {
		t.Errorf("gateway config = %v", gw)
	}
	if g := creds["C:/Users/svc-backup/AppData/Roaming/gcloud/application_default_credentials.json"]; g == nil || g["mode"] != "" || g["acl_checked"] != false || g["file_class"] != "gcloud_adc" {
		t.Errorf("gcloud adc = %v", g)
	}
	for _, f := range byKind["secret.credential_file"] {
		if f.ContentHash != core.ComputeContentHash(f.Kind, f.Key, f.Data) {
			t.Errorf("%s content hash not recomputed", f.Key)
		}
		for _, frag := range []string{"fixture-placeholder", "EXAMPLEKEYID"} {
			if strings.Contains(fmt.Sprint(f.Data), frag) {
				t.Errorf("%s carries a credential value (%s)", f.Key, frag)
			}
		}
	}
}

// TestWindowsCollectorPwshParity runs the collector script with pwsh against the fixture
// root, and against files with values where a name belongs, and compares it with the Go
// reference. Skipped when pwsh is not installed.
func TestWindowsCollectorPwshParity(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed; PowerShell parity not checked")
	}
	script, err := filepath.Abs(windowsCollectorPath)
	if err != nil {
		t.Fatal(err)
	}
	fixture, err := filepath.Abs(windowsFixtureRoot)
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(t.TempDir(), "Users", "odd")
	if err := os.MkdirAll(filepath.Join(home, ".aws"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, lines := range map[string][]string{
		".aws/credentials": {
			"[default]", "sk-LEAKabcdefghijk0123456789:", "  a_token: LEAK-a", "a1b2c3d4e5f6a7b8c9d0LEAK:", "  b_token: LEAK-b",
			"https://user:LEAK@example.com/?c_token=LEAK-c", "https://user:LEAK_token=abcdefgh@example.com/", "curl -u admin:LEAK -H \"X-Api-Key: LEAK-header\"",
			"mysql -pLEAK --admin-token=LEAK-option", "export D_TOKEN=LEAK-d", "run 'LEAK' my_token = abcdefgh", "LEAK+/abcd==", "LEAK=", "  e_token = LEAK-e",
			"  [\"LEAK\", x]", "[\"LEAK\"]", "f_token = LEAK-f",
			"max_tokens = 128000", "cookie_age = 1209600", "g_secret = ********", "h_secret = ••••••••", "i_secret = /LEAK9mQ2vR7", "j_secret = /run/secrets/j",
			"k_secret = $LeaK2024!", "l_secret = $PREFIX-$SUFFIX", "m_secret = $(cat m)", "n_secret = ${N:-LEAK-n}", "o_secret = ${O:-}", "p_secret = ${P:-${Q}}",
			"q_url = redis://:${P}@cache/0", "r_url = postgres://${U:-app}:${P:-LEAK}@db/app", "s_url = jdbc:mysql://db/app?user=a&Password=LEAK", "t_url = Server=db;Pwd=${P};",
		},
		".git-credentials": {
			"https://a:LEAK@git.example.com", "https://b:x@LEAK/y@git.example.com", "LEAK https://c:abcdefgh@git.example.com",
		},
	} {
		if err := os.WriteFile(filepath.Join(home, name), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, root := range []string{fixture, filepath.Dir(filepath.Dir(home))} {
		want, err := renderWindowsFixture(root)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(want, "LEAK") || !strings.Contains(want, "\nentry|") {
			t.Fatalf("Go reference:\n%s", want)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		work := t.TempDir()
		cmd := exec.CommandContext(ctx, pwsh, "-NoLogo", "-NoProfile", "-NonInteractive", "-File", script, "-FixtureRoot", root)
		cmd.Dir = work
		cmd.Env = append(os.Environ(), "PSModuleAnalysisCachePath="+filepath.Join(work, "analysis-cache"), "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("pwsh: %v\n%s", err, stderr.String())
		}
		if got := strings.ReplaceAll(string(out), "\r\n", "\n"); got != want {
			t.Errorf("PowerShell output differs from the Go reference:\n%s", firstDiff(want, got))
		}
	}
}

func firstDiff(want, got string) string {
	wl, gl := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := 0; i < len(wl) || i < len(gl); i++ {
		var w, g string
		if i < len(wl) {
			w = wl[i]
		}
		if i < len(gl) {
			g = gl[i]
		}
		if w != g {
			return fmt.Sprintf("line %d:\n want %q\n  got %q", i+1, w, g)
		}
	}
	return "no difference"
}

func sortedMapKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func containsString(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func reflectEqualStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
