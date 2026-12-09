package ad

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestUACFlagNames(t *testing.T) {
	got := UACFlagNames(UACAccountDisable | UACNormalAccount | UACDontExpirePassword | UACDontRequirePreauth)
	want := []string{"ACCOUNTDISABLE", "NORMAL_ACCOUNT", "DONT_EXPIRE_PASSWORD", "DONT_REQ_PREAUTH"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("UACFlagNames = %v, want %v", got, want)
	}
	if got := UACFlagNames(0); got != nil {
		t.Errorf("UACFlagNames(0) = %v", got)
	}
	if got := UACFlagNames(0x40000000); got != nil {
		t.Errorf("unknown bits should be ignored, got %v", got)
	}
	if !hasUAC(0x80200, UACTrustedForDelegation) || hasUAC(0x200, UACTrustedForDelegation) {
		t.Error("hasUAC")
	}
}

func TestParseFiletime(t *testing.T) {
	if ts, ok := ParseFiletime("116444736000000000"); !ok || !ts.Equal(time.Unix(0, 0)) {
		t.Errorf("unix epoch = %v %v", ts, ok)
	}
	want := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	if ts, ok := ParseFiletime(filetime(want)); !ok || !ts.Equal(want) || ts.Location() != time.UTC {
		t.Errorf("round trip = %v %v", ts, ok)
	}
	if ts, ok := ParseFiletime(" 134246592000000001 "); !ok || ts.Nanosecond() != 100 {
		t.Errorf("100 ns precision lost: %v %v", ts, ok)
	}
	for _, raw := range []string{"0", "9223372036854775807", "-1", "", "abc", "1e9", "99999999999999999999"} {
		if _, ok := ParseFiletime(raw); ok {
			t.Errorf("ParseFiletime(%q) should mean never/invalid", raw)
		}
	}
}

func TestParseGeneralizedTime(t *testing.T) {
	ts, ok := parseGeneralizedTime("20240102030405.0Z")
	if !ok || !ts.Equal(time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)) {
		t.Errorf("got %v %v", ts, ok)
	}
	for _, raw := range []string{"", "2024", "2024010203040X.0Z", "20241302030405.0Z"} {
		if _, ok := parseGeneralizedTime(raw); ok {
			t.Errorf("parseGeneralizedTime(%q) should fail", raw)
		}
	}
}

func TestAgeDays(t *testing.T) {
	if ageDays(testNow, testNow.Add(-36*time.Hour)) != 1 {
		t.Error("36h should be 1 day")
	}
	if ageDays(testNow, testNow.Add(48*time.Hour)) != 0 {
		t.Error("future times count as 0")
	}
}

func TestParseSID(t *testing.T) {
	for _, sid := range []string{testDomainSID + "-500", "S-1-5-32-544", "S-1-5-11", "S-1-1-0", "S-1-5-21-4294967295-1-2-4294967295"} {
		got, ok := ParseSID(encodeSID(sid))
		if !ok || got != sid {
			t.Errorf("binary %s decoded as %q %v", sid, got, ok)
		}
		if got, ok := ParseSID([]byte(sid)); !ok || got != sid {
			t.Errorf("text %s decoded as %q %v", sid, got, ok)
		}
	}
	valid := encodeSID(testDomainSID + "-500")
	bad := map[string][]byte{
		"empty":        nil,
		"short":        valid[:7],
		"revision":     append([]byte{2}, valid[1:]...),
		"zero subauth": {1, 0, 0, 0, 0, 0, 0, 5},
		"16 subauths":  append([]byte{1, 16, 0, 0, 0, 0, 0, 5}, make([]byte, 64)...),
		"length":       valid[:len(valid)-1],
		"trailing":     append(append([]byte(nil), valid...), 0),
		"text garbage": []byte("S-1-5-21-x"),
		"text inject":  []byte("S-1-5-21-1'; rm"),
	}
	for name, raw := range bad {
		if got, ok := ParseSID(raw); ok {
			t.Errorf("%s: ParseSID accepted %q", name, got)
		}
	}
}

func TestSplitSID(t *testing.T) {
	prefix, rid, ok := splitSID(testDomainSID + "-512")
	if !ok || prefix != testDomainSID || rid != 512 {
		t.Errorf("splitSID = %q %d %v", prefix, rid, ok)
	}
	for _, s := range []string{"", "S-1-5", "S-1-5-21-1-2-3-4294967296", "not-a-sid"} {
		if _, _, ok := splitSID(s); ok {
			t.Errorf("splitSID(%q) should fail", s)
		}
	}
}

func TestDESOnlyEncTypes(t *testing.T) {
	cases := map[int64]bool{
		0: false, 0x1: true, 0x2: true, 0x3: true, 0x4: false, 0x7: false, 0x18: false, 0x1c: false,
		0x20: false, 0x21: true, 0x10003: true,
	}
	for v, want := range cases {
		if got := desOnlyEncTypes(v); got != want {
			t.Errorf("desOnlyEncTypes(%#x) = %v, want %v", v, got, want)
		}
	}
}

func TestBroadLabels(t *testing.T) {
	s := &snapshot{domainSID: testDomainSID}
	for sid, want := range map[string]string{
		"S-1-5-11":     "Authenticated Users",
		"S-1-1-0":      "Everyone",
		domSID(513):    "Domain Users",
		domSID(515):    "Domain Computers",
		"S-1-5-32-545": "Users",
	} {
		if got, ok := s.broadLabel(sid); !ok || got != want {
			t.Errorf("broadLabel(%s) = %q %v", sid, got, ok)
		}
	}
	if _, ok := s.broadLabel("S-1-5-21-9-9-9-513"); ok {
		t.Error("Domain Users of another domain is not resolved by RID")
	}
	if _, ok := s.broadLabel(domSID(512)); ok {
		t.Error("Domain Admins is not a broad group")
	}
}

func TestReadOnlyAttributeLists(t *testing.T) {
	secret := []string{"unicodepwd", "userpassword", "ms-mcs-admpwd", "mslaps-password", "mslaps-encryptedpassword",
		"mslaps-encryptedpasswordhistory", "mslaps-encrypteddsrmpassword", "supplementalcredentials", "dbcspwd",
		"ntpwdhistory", "lmpwdhistory", "msds-managedpassword", "msds-keycredentiallink", "ms-pki-accountcredentials"}
	for _, list := range [][]string{domainAttributes, userAttributes, computerAttributes, groupAttributes} {
		for _, a := range list {
			for _, s := range secret {
				if strings.EqualFold(a, s) {
					t.Errorf("attribute list requests secret attribute %s", a)
				}
			}
			if a == "*" || a == "+" || strings.TrimSpace(a) == "" {
				t.Errorf("attribute list must name attributes, got %q", a)
			}
		}
	}
}
