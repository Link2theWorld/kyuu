package collectors

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

func TestWindowsWebFilesSection(t *testing.T) {
	facts := mustParseWindows(t, winOutput([]string{"host=WIN-A"}, "win_web_files",
		`root|C:\inetpub\wwwroot|iis_config|ok`,
		`root|D:\sites\shop|iis_config|truncated`,
		`file|C:\inetpub\wwwroot|C:\inetpub\wwwroot\up%0A===KYUU_END===.aspx|S-1-5-82-1|IIS%20APPPOOL\Shop|2026-12-01T10:00:00Z|2026-12-01T10:00:00Z|512|`+strings.Repeat("ab", 32)+`|asp_process;asp_request_input`,
		`file|C:\inetpub\wwwroot|C:\inetpub\wwwroot\big.aspx|||not-a-time||-5||unread`,
		`probe|C:\ProgramData\artx5v|dir|2026-12-01T10:00:00Z`,
		`status|partial|truncated`))
	roots := factsOf(facts, FactWindowsWebRoot)
	if len(roots) != 2 || roots[1].Data["state"] != "truncated" {
		t.Fatalf("roots = %v", roots)
	}
	var files []struct {
		Path        string   `json:"path"`
		ModifiedAt  string   `json:"modified_at"`
		Size        int64    `json:"size_bytes"`
		ContentRead bool     `json:"content_read"`
		Markers     []string `json:"markers"`
	}
	raw, err := json.Marshal(roots[0].Data["files"])
	if err != nil || json.Unmarshal(raw, &files) != nil || len(files) != 2 {
		t.Fatalf("files = %s", raw)
	}
	if strings.ContainsAny(files[0].Path, "\n\r") {
		t.Errorf("control character kept in %q", files[0].Path)
	}
	if len(files[0].Markers) != 2 || !files[0].ContentRead {
		t.Errorf("markers = %v", files[0].Markers)
	}
	if files[1].ModifiedAt != "" || files[1].ContentRead || files[1].Size != 0 {
		t.Errorf("unreadable file = %+v", files[1])
	}
	if p := factsOf(facts, FactWindowsProbeArtifact); len(p) != 1 || p[0].Data["path"] != `C:\ProgramData\artx5v` {
		t.Errorf("probes = %v", p)
	}
}

// A collector without the section leaves it in missing_sections and adds no web root fact.
func TestWindowsWebFilesMissingSection(t *testing.T) {
	facts := mustParseWindows(t, winOutput([]string{"host=WIN-A"}, "win_users", `status|ok|`))
	if n := len(factsOf(facts, FactWindowsWebRoot)); n != 0 {
		t.Fatalf("%d web root facts without the section", n)
	}
	missing := factsOf(facts, FactWindowsCollection)[0].Data["missing_sections"].([]string)
	if !strings.Contains(strings.Join(missing, " "), WinSectionWebFiles) {
		t.Fatalf("missing_sections = %v", missing)
	}
}

// The markers run in .NET. All but the lookbehind is RE2 syntax, so their meaning is checked here
// without pwsh.
func TestWindowsWebMarkerPatterns(t *testing.T) {
	re := regexp.MustCompile(`(?m)^    @\('([a-z_]+)', '(.+)'\),?$`)
	patterns := make(map[string]*regexp.Regexp)
	_, list, _ := strings.Cut(WindowsCollectScript(), "\n$script:WebMarkers = @(\n")
	for _, m := range re.FindAllStringSubmatch(list, -1) {
		patterns[m[1]] = regexp.MustCompile(`(?i)` + strings.Replace(m[2], `(?<![\w>:$.])`, `(?:^|[^\w>:$.])`, 1))
	}
	if len(patterns) != 15 {
		t.Fatalf("found %d markers", len(patterns))
	}
	for _, tc := range []struct{ marker, hit, miss string }{
		{"php_request_to_exec", `<?php system($_GET['c']);`, `re.exec(x); $_GET['c']`},
		{"php_decode_to_eval", `eval(base64_decode($x));`, `$t = base64_decode($x);`},
		{"php_request_callable", `$_GET['a']($_GET['b']);`, `isset($_GET['a']);`},
		{"asp_eval_request", `eval(Request.Item["k"],"unsafe");`, `var total = evaluate(order);`},
		{"asp_request_input", `Request.QueryString["id"]`, `RequestFactory.Create()`},
		{"asp_process", `new ProcessStartInfo("x")`, `ProcessOrder(id)`},
		{"database_log_header", `mysqld, Version: 8.0. started with:`, `mysqld is a server`},
	} {
		p := patterns[tc.marker]
		if p == nil || !p.MatchString(tc.hit) || p.MatchString(tc.miss) {
			t.Errorf("%s: pattern %v on %q / %q", tc.marker, p, tc.hit, tc.miss)
		}
	}
}
