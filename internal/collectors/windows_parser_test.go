package collectors

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const winTestMachineSID = "S-1-5-21-1111111111-2222222222-3333333333"

// winOutput assembles collector output from META lines and sections given as
// "name" followed by record lines, e.g. winOutput([]string{"host=WIN-A"}, "win_users", "user|a|...").
func winOutput(meta []string, sections ...string) string {
	var b strings.Builder
	b.WriteString("===KYUU_META===\nformat=kyuu-windows/1\n")
	for _, m := range meta {
		b.WriteString(m + "\n")
	}
	for _, s := range sections {
		if !strings.Contains(s, "|") && !strings.Contains(s, "\n") {
			b.WriteString("===KYUU_SECTION:" + s + "===\n")
			continue
		}
		b.WriteString(s + "\n")
	}
	b.WriteString("===KYUU_END===\n")
	return b.String()
}

func mustParseWindows(t *testing.T, raw string) []core.Fact {
	t.Helper()
	facts, err := ParseCollectorOutput("ssh", core.TargetConfig{ID: "win-a"}, raw)
	if err != nil {
		t.Fatalf("ParseCollectorOutput: %v", err)
	}
	return facts
}

func factsOf(facts []core.Fact, kind string) []core.Fact {
	var out []core.Fact
	for _, f := range facts {
		if f.Kind == kind {
			out = append(out, f)
		}
	}
	return out
}

func TestIsWindowsCollectorOutput(t *testing.T) {
	for raw, want := range map[string]bool{
		"===KYUU_META===\nformat=kyuu-windows/1\n===KYUU_END===\n":                         true,
		"banner\r\n===KYUU_META===\r\nos_id=windows\r\n===KYUU_SECTION:win_users===\r\n":   true,
		"===KYUU_META===\nos_id=ubuntu\n===KYUU_SECTION:users===\nformat=kyuu-windows/1\n": false,
		"no meta format=kyuu-windows/1\n":                                                  false,
	} {
		if got := isWindowsCollectorOutput(raw); got != want {
			t.Errorf("isWindowsCollectorOutput(%q) = %v, want %v", raw, got, want)
		}
	}
}

func TestParseWindowsOutputFraming(t *testing.T) {
	raw := "#< CLIXML\nbanner ===KYUU_SECTION:win_users===\n" + // before META: ignored
		"===KYUU_META===\r\n" +
		"format=kyuu-windows/1\r\n" +
		"host=WIN%2DA\r\n" +
		"host=SECOND\r\n" + // duplicate key: first wins
		"Bad-Key=x\r\n" + // invalid key
		"novalue\r\n" +
		"===KYUU_SECTION:win_users===\r\n" +
		"user|alice|S-1-5-21-1-2-3-1001|True||True||Local|\r\n" +
		"status|ok|\r\n" +
		"status|denied|forged\r\n" + // second status ignored
		"===KYUU_SECTION:win_bogus===\r\n" + // unknown section
		"user|mallory|S-1-5-21-1-2-3-1002|True||True||Local|\r\n" +
		"===KYUU_SECTION:win_users===\r\n" + // duplicate section
		"user|eve|S-1-5-21-1-2-3-1003|True||True||Local|\r\n" +
		"===KYUU_SECTION:win_rdp===\r\n" +
		"Kv|nla|0\r\n" + // invalid tag
		"kv|nla|1\r\n" +
		"===KYUU_END===\r\n" +
		"===KYUU_SECTION:win_smb===\r\nkv|smb1_server_cfg|True\r\n" // after END: ignored
	snap, err := parseWindowsOutput(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !snap.complete {
		t.Error("END marker not seen")
	}
	if snap.meta["host"] != "WIN-A" || len(snap.meta) != 2 {
		t.Errorf("meta = %v", snap.meta)
	}
	users := snap.section(WinSectionUsers)
	if users == nil || len(users.records) != 1 || users.records[0].f(0) != "alice" || users.state != "ok" {
		t.Fatalf("win_users = %+v", users)
	}
	if len(snap.unknown) != 1 || snap.unknown[0] != "win_bogus" || len(snap.duplicate) != 1 {
		t.Errorf("unknown=%v duplicate=%v", snap.unknown, snap.duplicate)
	}
	if rdp := snap.section(WinSectionRDP); rdp.kv()["nla"] != "1" || rdp.state != "" {
		t.Errorf("win_rdp = %+v", rdp)
	}
	if snap.section(WinSectionSMB) != nil {
		t.Error("section after END parsed")
	}
	if snap.dropped < 3 {
		t.Errorf("dropped = %d, want >= 3", snap.dropped)
	}

	if _, err := parseWindowsOutput("no meta here\n"); err == nil {
		t.Error("output without META accepted")
	}
	incomplete, err := parseWindowsOutput("===KYUU_META===\nformat=kyuu-windows/1\n===KYUU_SECTION:win_users===\nuser|a|S-1-5-21-1-2-3-1001|True||True||Local|\n")
	if err != nil || incomplete.complete || len(incomplete.section(WinSectionUsers).records) != 1 {
		t.Errorf("truncated output: complete=%v err=%v", incomplete.complete, err)
	}
}

func TestParseWindowsOutputBounds(t *testing.T) {
	long := strings.Repeat("A", winMaxLineBytes+1)
	manyFields := "user" + strings.Repeat("|x", winMaxFields+1)
	bigField := "user|" + strings.Repeat("%41", winMaxFieldBytes+1)
	raw := winOutput(nil, WinSectionUsers,
		"user|"+long,
		manyFields,
		bigField,
		"user|bob|S-1-5-21-1-2-3-1002|True||True||Local|",
		"status|ok|")
	snap, err := parseWindowsOutput(raw)
	if err != nil {
		t.Fatal(err)
	}
	users := snap.section(WinSectionUsers)
	if len(users.records) != 1 || users.records[0].f(0) != "bob" || !users.truncated || snap.dropped != 3 {
		t.Fatalf("records=%d truncated=%v dropped=%d", len(users.records), users.truncated, snap.dropped)
	}

	var b strings.Builder
	for i := 0; i < winMaxRecords+5; i++ {
		fmt.Fprintf(&b, "addr|1|192.0.2.%d|24\n", i%250)
	}
	snap, err = parseWindowsOutput(winOutput(nil, WinSectionNetwork, strings.TrimSuffix(b.String(), "\n")))
	if err != nil {
		t.Fatal(err)
	}
	if n := snap.section(WinSectionNetwork); len(n.records) != winMaxRecords || !n.truncated {
		t.Fatalf("records=%d truncated=%v", len(n.records), n.truncated)
	}

	var meta []string
	for i := 0; i < winMaxMetaKeys+10; i++ {
		meta = append(meta, fmt.Sprintf("k%d=v", i))
	}
	snap, err = parseWindowsOutput(winOutput(meta))
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.meta) != winMaxMetaKeys {
		t.Fatalf("meta keys = %d", len(snap.meta))
	}
}

func TestDecodeWindowsField(t *testing.T) {
	for in, want := range map[string]string{
		"plain":           "plain",
		"a%20b":           "a b",
		"%7C%25":          "|%",
		"%E4%B8%AD":       "中",
		"bad%zz%4":        "bad%zz%4",
		"%":               "%",
		"%FF%FE":          "\uFFFD",
		"%0A===KYUU_END=": "\n===KYUU_END=",
	} {
		if got := decodeWindowsField(in); got != want {
			t.Errorf("decodeWindowsField(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWindowsFactsEscapeHostileText(t *testing.T) {
	esc := "%1B%5B31m" // ESC [31m
	rlo := "%E2%80%AE" // U+202E RIGHT-TO-LEFT OVERRIDE
	nul := "%00"
	raw := winOutput([]string{"host=WIN" + esc + "A", "machine_sid=" + winTestMachineSID},
		WinSectionListening,
		"sock|tcp|0.0.0.0|8080|900|evil"+esc+"proc|C:\\x"+rlo+"exe.txt|"+nul+"|S-1-5-18|",
		"sock|tcp|0.0.0.0|99999|901|big|||||",
		"sock|tcp|not-an-ip|80|902|bad|||||",
		"sock|sctp|0.0.0.0|80|903|bad|||||",
		"status|ok|",
		WinSectionUsers,
		"user|mal"+esc+"lory"+rlo+"|"+winTestMachineSID+"-1005|True|not-a-time|True||Local|C:\\Users\\mallory",
		"user||S-1-5-21-1-2-3-9|True||True||Local|",
		"member|S-1-5-32-544|x"+esc+"|"+winTestMachineSID+"-1005|User|Local",
		"status|ok|",
		WinSectionServices,
		"svc|Ev"+rlo+"il|Display%0Aline2|Auto|Running|False|LocalSystem|S-1-5-18|10|C:\\a.exe --password hunter2 /token:abc pass=xyz|C:\\a.exe|False|True||",
		"status|ok|")
	facts := mustParseWindows(t, raw)
	for _, f := range facts {
		s := fmt.Sprint(f.Data) + f.Key
		for _, bad := range []string{"\x1b", "\u202e", "\x00", "\n", "hunter2", "abc pass", "xyz"} {
			if strings.Contains(s, bad) {
				t.Errorf("%s/%s contains %q: %s", f.Kind, f.Key, bad, s)
			}
		}
	}
	socks := factsOf(facts, FactHostSocket)
	if len(socks) != 1 || socks[0].Data["port"] != 8080 {
		t.Fatalf("sockets = %v", socks)
	}
	if _, ok := socks[0].Data["firewall_allowed"]; ok {
		t.Error("firewall_allowed set without firewall data")
	}
	users := factsOf(facts, FactHostUser)
	if len(users) != 1 || users[0].Data["uid"] != 1005 || users[0].Data["last_login_at"] != nil || users[0].Data["administrator"] != true {
		t.Fatalf("users = %v", users)
	}
	svc := factsOf(facts, FactWindowsService)
	if len(svc) != 1 || !strings.Contains(svc[0].Data["command_line"].(string), "[REDACTED]") {
		t.Fatalf("services = %v", svc)
	}
	coll := factsOf(facts, FactWindowsCollection)[0].Data
	if coll["complete"] != true || len(coll["missing_sections"].([]string)) != len(WindowsSections)-3 {
		t.Errorf("collection = %v", coll)
	}
}

func TestRedactWinCommandLine(t *testing.T) {
	for in, want := range map[string]string{
		`app.exe --password hunter2 -v`:            `app.exe --password [REDACTED] -v`,
		`app.exe /token:abc123`:                    `app.exe /token:[REDACTED]`,
		`app.exe -ApiKey "a b c"`:                  `app.exe -ApiKey [REDACTED]`,
		`app.exe --db postgres://u:pw@db.test/x`:   `app.exe --db postgres://u:[REDACTED]@db.test/x`,
		`app.exe CLIENT_SECRET=s3 --name keep`:     `app.exe CLIENT_SECRET=[REDACTED] --name keep`,
		`svchost.exe -k NetworkService -p`:         `svchost.exe -k NetworkService -p`,
		`app.exe --authorization 'Bearer x' --dry`: `app.exe --authorization [REDACTED] --dry`,
	} {
		if got := redactWinCommandLine(in); got != want {
			t.Errorf("redactWinCommandLine(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWindowsCredentialRecordsValidated(t *testing.T) {
	user := winTestMachineSID + "-1001"
	raw := winOutput([]string{"machine_sid=" + winTestMachineSID},
		WinSectionUsers,
		"user|alice|"+user+"|True||True||Local|C:\\Users\\alice",
		"status|ok|",
		WinSectionCredentials,
		"scan|root",
		"file|C:/Users/alice/.aws/credentials|aws_cli|alice|"+user+"|120|1700000000",
		"entry|C:/Users/alice/.aws/credentials|3|inline|other|default.aws_secret_access_key|sha256:0123456789abcdef",
		"entry|C:/Users/alice/.aws/credentials|4|plaintext|other|x|sha256:0123456789abcdef",
		"entry|C:/Users/other/file|5|inline|other|y|sha256:0123456789abcdef",
		"acl|C:/Users/alice/.aws/credentials|"+user+"|A,S-1-5-18,001F01FF;A,"+user+",001F01FF;A,S-1-1-0,00120089",
		"end|C:/Users/alice/.aws/credentials",
		"file|C:/Users/alice/../../Windows/x|aws_cli|alice||1|0",
		"file|/etc/shadow|aws_cli|alice||1|0",
		"file|C:/Users/alice/x%0Ay|aws_cli|alice||1|0",
		"file|C:/Users/alice/.kube/config|unknown_class|alice||1|0",
		"file|C:/Users/alice/.git-credentials|git_credentials|alice||-5|-1",
		"entry|C:/Users/alice/.git-credentials|1|inline|uri_pw|https://git.example.com|sha256:0123456789abcdef",
		"end|C:/Users/alice/.git-credentials",
		"status|ok|")
	creds := factsOf(mustParseWindows(t, raw), "secret.credential_file")
	if len(creds) != 2 {
		t.Fatalf("credential facts = %d: %v", len(creds), creds)
	}
	aws, git := creds[0].Data, creds[1].Data
	if creds[0].Key != "C:/Users/alice/.aws/credentials" {
		aws, git = git, aws
	}
	if aws["mode"] != "0604" || aws["world_readable"] != true || aws["uid"] != 1001 || aws["entry_count"] != 1 || aws["scan_mode"] != "root" {
		t.Errorf("aws = %v", aws)
	}
	if readers := aws["readers"].([]string); len(readers) != 3 || !containsString(readers, "Everyone") || !containsString(readers, "alice") {
		t.Errorf("readers = %v", readers)
	}
	if git["mode"] != "" || git["size_bytes"] != int64(0) || git["acl_checked"] != false {
		t.Errorf("git = %v", git)
	}
}

// A host without Defender keeps the section "ok" and says so in windows.defender; a status that
// could not be read leaves installed unset.
func TestWindowsDefenderFactInstalled(t *testing.T) {
	for _, tc := range []struct {
		name, body, state string
		installed         any // nil when the fact has no installed key
	}{
		{"not installed", "kv|installed|False\nkv|available|False\nav|Contoso Endpoint|266240\nstatus|ok|", "ok", false},
		{"installed", "kv|installed|True\nkv|available|True\nkv|realtime_enabled|True\nstatus|ok|", "ok", true},
		{"status unread", "kv|available|False\nstatus|error|status", "error", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			facts := factsOf(mustParseWindows(t, winOutput(nil, WinSectionDefender, tc.body)), FactWindowsDefender)
			if len(facts) != 1 {
				t.Fatalf("defender facts = %v", facts)
			}
			d := facts[0].Data
			if got, ok := d["installed"]; d["status_state"] != tc.state || got != tc.installed || ok != (tc.installed != nil) {
				t.Errorf("windows.defender = %v", d)
			}
			if tc.installed == false && (d["available"] != false || !reflectEqualStrings(d["third_party_av"].([]string), []string{"Contoso Endpoint"})) {
				t.Errorf("windows.defender = %v", d)
			}
		})
	}
}

// third_party_av_known says whether third_party_av is the full list: Security Center was read, or
// does not exist (Windows Server). Output without av_state leaves it unset.
func TestWindowsDefenderFactThirdPartyKnown(t *testing.T) {
	for _, tc := range []struct {
		avState string
		known   any // nil when the fact has no third_party_av_known key
	}{
		{"", nil},
		{"ok", true},
		{"unavailable", true},
		{"denied", false},
		{"error", false},
	} {
		t.Run(firstNonEmptyString(tc.avState, "absent"), func(t *testing.T) {
			body := "kv|installed|True\nkv|available|True\nkv|realtime_enabled|False\nkv|am_running_mode|Not running\n"
			if tc.avState != "" {
				body += "kv|av_state|" + tc.avState + "\n"
			}
			facts := factsOf(mustParseWindows(t, winOutput(nil, WinSectionDefender, body+"status|ok|")), FactWindowsDefender)
			if len(facts) != 1 {
				t.Fatalf("defender facts = %v", facts)
			}
			if got, ok := facts[0].Data["third_party_av_known"]; ok != (tc.known != nil) || got != tc.known {
				t.Errorf("third_party_av_known = %v (present %v), want %v", got, ok, tc.known)
			}
		})
	}
}

// binary_exists is left out of services and task actions whose binary the collector could not
// check.
func TestWindowsAutostartBinaryExists(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want any // nil when binary_exists is left out
	}{
		{"True", true},
		{"False", false},
		{"", nil},
	} {
		t.Run(firstNonEmptyString(tc.raw, "unchecked"), func(t *testing.T) {
			facts := mustParseWindows(t, winOutput(nil,
				WinSectionServices, `svc|AcmeAgent|Acme Agent|Auto|Running|False|LocalSystem|S-1-5-18|2900|C:\Apps\agent.exe|C:\Apps\agent.exe|False|`+tc.raw+`||`, "status|ok|",
				WinSectionTasks, `task|\Acme\|Nightly|Ready|alice|SYSTEM|S-1-5-18|||Highest|ServiceAccount|Daily`,
				`action|\Acme\|Nightly|0|exec|C:\Apps\agent.exe|||C:\Apps\agent.exe|`+tc.raw+`||`, "status|ok|"))
			svc := factsOf(facts, FactWindowsService)
			tasks := factsOf(facts, FactWindowsScheduledTask)
			if len(svc) != 1 || len(tasks) != 1 {
				t.Fatalf("services %v, tasks %v", svc, tasks)
			}
			acts, _ := tasks[0].Data["actions"].([]any)
			if len(acts) != 1 {
				t.Fatalf("task actions = %v", tasks[0].Data["actions"])
			}
			act, _ := acts[0].(map[string]any)
			for name, data := range map[string]map[string]any{"service": svc[0].Data, "task action": act} {
				if got, ok := data["binary_exists"]; ok != (tc.want != nil) || got != tc.want {
					t.Errorf("%s binary_exists = %v (present %v), want %v", name, got, ok, tc.want)
				}
			}
		})
	}
}

// A registry key the collector could not read (<key>_state) leaves what it holds unknown: no RDP,
// SMBv1 or WinRM verdict rests on it.
func TestWindowsFactsUnreadRegistryKeys(t *testing.T) {
	check := func(t *testing.T, section, kind, body string, want map[string]any) {
		t.Helper()
		facts := factsOf(mustParseWindows(t, winOutput(nil, section, body)), kind)
		if len(facts) != 1 {
			t.Fatalf("%s facts = %v", kind, facts)
		}
		for k, w := range want {
			if got, ok := facts[0].Data[k]; ok != (w != nil) || got != w {
				t.Errorf("%s = %v (present %v), want %v", k, got, ok, w)
			}
		}
	}
	t.Run("rdp", func(t *testing.T) {
		for _, tc := range []struct {
			name, body   string
			enabled, nla any // nil when unknown
		}{
			{"read", "kv|deny_connections|0\nkv|nla|0\nkv|security_layer|2\nstatus|ok|", true, false},
			{"policy unread", "kv|deny_connections|0\nkv|nla|0\nkv|security_layer|2\nkv|policy_state|denied\nstatus|partial|policy", nil, nil},
			{"rdp-tcp unread, NLA required by policy", "kv|deny_connections|0\nkv|rdp_tcp_state|denied\nkv|policy_nla|1\nstatus|partial|rdp_tcp", true, nil},
			{"rdp-tcp unread, NLA off by policy", "kv|deny_connections|0\nkv|rdp_tcp_state|denied\nkv|policy_nla|0\nstatus|partial|rdp_tcp", true, false},
			{"terminal server unread", "kv|terminal_server_state|denied\nkv|nla|1\nkv|security_layer|2\nstatus|partial|terminal_server", nil, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				check(t, WinSectionRDP, FactWindowsRDP, tc.body, map[string]any{"enabled": tc.enabled, "nla_required": tc.nla})
			})
		}
	})
	t.Run("smb", func(t *testing.T) {
		for _, tc := range []struct {
			name, body string
			smb1       any // nil when unknown
		}{
			{"driver on demand", "kv|cfg_state|denied\nkv|smb1_driver_present|True\nkv|smb1_driver_start|3\nstatus|partial|server_configuration", true},
			{"no driver", "kv|cfg_state|denied\nkv|smb1_driver_present|False\nstatus|partial|server_configuration", false},
			{"driver unread, SMB1 value on", "kv|cfg_state|denied\nkv|smb1_registry|1\nkv|srv_state|denied\nstatus|partial|server_configuration;srv", nil},
			{"driver unread, SMB1 value off", "kv|cfg_state|denied\nkv|smb1_registry|0\nkv|srv_state|denied\nstatus|partial|server_configuration;srv", false},
			{"parameters unread, driver on demand", "kv|cfg_state|denied\nkv|lanman_parameters_state|denied\nkv|smb1_driver_present|True\nkv|smb1_driver_start|3\nstatus|partial|server_configuration;lanman_parameters", nil},
			{"parameters unread, driver disabled", "kv|cfg_state|denied\nkv|lanman_parameters_state|denied\nkv|smb1_driver_present|True\nkv|smb1_driver_start|4\nstatus|partial|server_configuration;lanman_parameters", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				check(t, WinSectionSMB, FactWindowsSMB, tc.body, map[string]any{"smb1_enabled": tc.smb1})
			})
		}
	})
	t.Run("winrm", func(t *testing.T) {
		for _, tc := range []struct {
			name, body   string
			unenc, basic any // nil when unknown
		}{
			{"read", "kv|service_allow_unencrypted|false\nkv|service_auth_basic|true\nstatus|ok|", false, true},
			{"policy unread", "kv|policy_state|denied\nkv|service_allow_unencrypted|false\nkv|service_auth_basic|true\nstatus|partial|policy", nil, nil},
		} {
			t.Run(tc.name, func(t *testing.T) {
				check(t, WinSectionWinRM, FactWindowsWinRM, tc.body, map[string]any{"allow_unencrypted": tc.unenc, "basic_auth": tc.basic})
			})
		}
	})
}
