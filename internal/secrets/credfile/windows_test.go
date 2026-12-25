package credfile

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The Windows collector (scripts/kyuu-windows-collect.ps1) re-implements the analyzers of
// this package in PowerShell. These checks keep its tables and patterns identical to the
// Go ones; TestWindowsCollectorPwshParity in internal/collectors compares whole outputs
// when pwsh is installed.

func readWindowsCollector(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../../scripts/kyuu-windows-collect.ps1")
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

// psBlock returns the text of `$script:<name> = @(...)` up to the closing parenthesis line.
func psBlock(t *testing.T, script, name string) string {
	t.Helper()
	start := strings.Index(script, "$script:"+name+" = @(")
	if start < 0 {
		t.Fatalf("$script:%s not found", name)
	}
	rest := script[start:]
	if end := strings.Index(rest, ")\n"); end >= 0 && !strings.Contains(rest[:end], "\n") {
		return rest[:end]
	}
	end := strings.Index(rest, "\n)\n")
	if end < 0 {
		t.Fatalf("$script:%s not terminated", name)
	}
	return rest[:end]
}

func psStrings(block string) []string {
	var out []string
	for _, m := range regexp.MustCompile(`'([^']*)'`).FindAllStringSubmatch(block, -1) {
		out = append(out, m[1])
	}
	return out
}

func psRegex(t *testing.T, script, name string) string {
	t.Helper()
	re := regexp.MustCompile(`\$script:` + name + ` = New-Object System\.Text\.RegularExpressions\.Regex\('([^']*)'\)`)
	m := re.FindStringSubmatch(script)
	if m == nil {
		t.Fatalf("regex $script:%s not found", name)
	}
	return strings.ReplaceAll(m[1], `\z`, `$`)
}

func TestWindowsCatalogMatchesCollector(t *testing.T) {
	script := readWindowsCollector(t)
	var got [][3]string
	for _, m := range regexp.MustCompile(`@\('([a-z_]+)', '([a-z]+)', '([^']+)'\)`).FindAllStringSubmatch(psBlock(t, script, "CredCatalog"), -1) {
		got = append(got, [3]string{m[1], m[2], m[3]})
	}
	want := WindowsHomeCatalog()
	if len(got) != len(want) {
		t.Fatalf("collector catalog has %d entries, Go has %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("catalog[%d] = %v, want %v", i, got[i], want[i])
		}
		if !IsKnownClass(want[i][0]) {
			t.Errorf("catalog[%d] class %q unknown", i, want[i][0])
		}
	}
	if g := psStrings(psBlock(t, script, "GatewayNames")); strings.Join(g, ",") != strings.Join(GatewayFileNames(), ",") {
		t.Errorf("gateway names = %v, want %v", g, GatewayFileNames())
	}
}

func TestWindowsAnalyzerTablesMatchCollector(t *testing.T) {
	script := readWindowsCollector(t)
	for name, want := range map[string][]string{
		"NameExclude": nameExcludeSuffixes,
		"NameInclude": nameIncludeTokens,
	} {
		if got := psStrings(psBlock(t, script, name)); strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("$script:%s = %v, want %v", name, got, want)
		}
	}
	for name, re := range map[string]*regexp.Regexp{
		"SanitizeRe":    sanitizeRe,
		"UriPwRe":       uriPasswordRe,
		"DbPwRe":        dbPasswordRe,
		"DefaultRe":     defaultRe,
		"VariableRe":    variableRe,
		"PathRe":        pathRe,
		"DigitsRe":      digitsRe,
		"GithubRe":      githubPrefixRe,
		"SlackRe":       slackPrefixRe,
		"AwsKeyIdRe":    awsKeyIDRe,
		"BlockScalarRe": blockScalarRe,
		"AddressRe":     addressRe,
		"LongWordRe":    longWordRe,
		"MixedWordRe":   mixedWordRe,
		"LastNameRe":    lastNameRe,
		"SetsNameRe":    setsNameRe,
		"SchemeRe":      schemeRe,
		"PemBeginRe":    pemBeginRe,
		"GatewayRe":     gatewayRe,
	} {
		if got := psRegex(t, script, name); got != re.String() {
			t.Errorf("$script:%s = %q, want %q", name, got, re.String())
		}
	}
	for name, want := range map[string]int{
		"MaxParseBytes":     MaxParseBytes,
		"MaxEntriesPerFile": MaxEntriesPerFile,
		"MaxKeyNameLen":     MaxKeyNameLen,
		"MaxComponentLen":   MaxComponentLen,
		"MaxFiles":          MaxFiles,
		"MaxHomes":          MaxHomes,
	} {
		m := regexp.MustCompile(`\$script:` + name + ` = (\d+)\n`).FindStringSubmatch(script)
		if m == nil {
			t.Errorf("$script:%s not found", name)
			continue
		}
		if n, _ := strconv.Atoi(m[1]); n != want {
			t.Errorf("$script:%s = %d, want %d", name, n, want)
		}
	}
	for name, want := range map[string]string{
		"OpensshMagic":       opensshMagicB64,
		"OpensshUnencrypted": opensshUnencryptedB64,
	} {
		if !strings.Contains(script, "$script:"+name+" = '"+want+"'\n") {
			t.Errorf("$script:%s differs from Go", name)
		}
	}
}

func TestParseEntryValidatesFields(t *testing.T) {
	for _, tc := range []struct {
		fields []string
		ok     bool
	}{
		{[]string{"3", "inline", "other", "default.aws_secret_access_key", "sha256:0123456789abcdef"}, true},
		{[]string{"3", "ref", "", "env.TOKEN", ""}, true},
		{[]string{"3", "plaintext", "other", "k", "sha256:0123456789abcdef"}, false},
		{[]string{"3", "inline", "bogus", "k", "sha256:0123456789abcdef"}, false},
		{[]string{"3", "inline", "other", ""}, false},
	} {
		e, ok := ParseEntry(tc.fields)
		if ok != tc.ok {
			t.Errorf("ParseEntry(%v) ok = %v, want %v", tc.fields, ok, tc.ok)
		}
		if ok && strings.ContainsAny(e.KeyName, " |\n") {
			t.Errorf("key name not sanitized: %q", e.KeyName)
		}
	}
	if e, ok := ParseEntry([]string{"1", "inline", "other", "a b|c\x1b", "sha256:0123456789abcdef"}); !ok || e.KeyName != "a_b_c_" {
		t.Errorf("hostile key name parsed as %q (%v)", e.KeyName, ok)
	}
}
