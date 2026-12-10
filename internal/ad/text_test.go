package ad

import (
	"reflect"
	"strings"
	"testing"
)

func TestCleanText(t *testing.T) {
	cases := []struct {
		in   string
		max  int
		want string
	}{
		{"  alice  ", 10, "alice"},
		{"a\nb\tc", 20, `a\x0ab\x09c`},
		{"del\x7f", 20, `del\x7f`},
		{"c1\u0085x", 20, `c1\x85x`},
		{"`whoami`", 20, `\x60whoami\x60`},
		{"evil\u202egnp.exe", 30, `evil\u202egnp.exe`},
		{"zero\u200bwidth", 30, `zero\u200bwidth`},
		{"line\u2028sep", 30, `line\u2028sep`},
		{"bom\ufeff", 30, `bom\ufeff`},
		{"bad\xff\xfeutf8", 30, "bad??utf8"},
		{"日本語の名前", 3, "日本語..."},
		{"abcdef", 6, "abcdef"},
		{"abcdef", 5, "abcde..."},
		{"ab\ncd", 4, "ab..."},
		{"x", 0, ""},
		{"   ", 5, ""},
	}
	for _, tc := range cases {
		if got := cleanText(tc.in, tc.max); got != tc.want {
			t.Errorf("cleanText(%q, %d) = %q, want %q", tc.in, tc.max, got, tc.want)
		}
	}
	long := strings.Repeat("\x1b", 10000)
	if got := cleanText(long, 64); len([]rune(got)) > 64+3 {
		t.Errorf("escaped output exceeds the limit: %d runes", len([]rune(got)))
	}
}

func TestSplitDN(t *testing.T) {
	got := splitDN(`CN=Smith\, John,OU=Sales\\Team,DC=example,DC=com`)
	want := []string{`CN=Smith\, John`, `OU=Sales\\Team`, "DC=example", "DC=com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("splitDN = %q", got)
	}
	long := "CN=" + strings.Repeat("y", 100000) + ",DC=example,DC=com"
	if parts := splitDN(long); len(parts) != 3 {
		t.Errorf("long DN split into %d parts", len(parts))
	}
}

func TestDomainNames(t *testing.T) {
	if got := domainDN("OU=Servers, dc=Example ,DC=com"); got != "DC=Example,DC=com" {
		t.Errorf("domainDN = %q", got)
	}
	cases := map[string]string{
		"DC=Example,DC=com":              "example.com",
		"OU=x,DC=corp,DC=example,DC=com": "corp.example.com",
		"DC=ex ample,DC=com":             "",
		"DC=-bad,DC=com":                 "",
		"DC=example\u202e,DC=com":        "",
		"OU=only":                        "",
	}
	for dn, want := range cases {
		if got := domainDNSName(dn); got != want {
			t.Errorf("domainDNSName(%q) = %q, want %q", dn, got, want)
		}
	}
}

func TestForeignSID(t *testing.T) {
	if sid, ok := foreignSID("CN=S-1-5-11,CN=ForeignSecurityPrincipals," + testBase); !ok || sid != "S-1-5-11" {
		t.Errorf("foreignSID = %q %v", sid, ok)
	}
	for _, dn := range []string{
		"CN=S-1-5-11,CN=Users," + testBase,
		"CN=notasid,CN=ForeignSecurityPrincipals," + testBase,
		"CN=S-1-5-11",
		"",
	} {
		if _, ok := foreignSID(dn); ok {
			t.Errorf("foreignSID(%q) should fail", dn)
		}
	}
}

func TestPowerShellQuoting(t *testing.T) {
	if got := psQuote("a'b"); got != "'a''b'" {
		t.Errorf("psQuote = %s", got)
	}
	if got := psIdentity(domSID(500)); got != "'"+domSID(500)+"'" {
		t.Errorf("psIdentity = %s", got)
	}
	for _, bad := range []string{"", "Administrator", "S-1-5-21-1'; Remove-ADUser *", "S-1-5-21-1-2-3-500 -Confirm:$false"} {
		if got := psIdentity(bad); got != "" {
			t.Errorf("psIdentity(%q) = %q", bad, got)
		}
	}
	if commentName("bob.adm") != "bob.adm" || commentName("svc$") != "svc$" {
		t.Error("plain names should be kept in comments")
	}
	for _, bad := range []string{"", "a b", "x\ny", "-dash", "name`", "a;b", strings.Repeat("a", 65)} {
		if commentName(bad) != "" {
			t.Errorf("commentName(%q) should be empty", bad)
		}
	}
}
