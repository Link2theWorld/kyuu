// Package ad audits Active Directory over LDAP. It only binds and searches: no add, modify,
// delete, rename, or password operation exists in this package. Directory data is reduced to the
// few fields the rules need before it becomes a fact; raw LDAP results are never stored.
package ad

import (
	"encoding/binary"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// userAccountControl bits (MS-ADTS 2.2.16).
const (
	UACAccountDisable             = 0x00000002
	UACLockout                    = 0x00000010
	UACPasswdNotRequired          = 0x00000020
	UACEncryptedTextPwdAllowed    = 0x00000080
	UACNormalAccount              = 0x00000200
	UACInterdomainTrustAccount    = 0x00000800
	UACWorkstationTrustAccount    = 0x00001000
	UACServerTrustAccount         = 0x00002000
	UACDontExpirePassword         = 0x00010000
	UACTrustedForDelegation       = 0x00080000
	UACNotDelegated               = 0x00100000
	UACUseDESKeyOnly              = 0x00200000
	UACDontRequirePreauth         = 0x00400000
	UACTrustedToAuthForDelegation = 0x01000000
	UACPartialSecretsAccount      = 0x04000000
)

var uacFlagNames = []struct {
	bit  int64
	name string
}{
	{UACAccountDisable, "ACCOUNTDISABLE"},
	{UACLockout, "LOCKOUT"},
	{UACPasswdNotRequired, "PASSWD_NOTREQD"},
	{UACEncryptedTextPwdAllowed, "ENCRYPTED_TEXT_PWD_ALLOWED"},
	{UACNormalAccount, "NORMAL_ACCOUNT"},
	{UACInterdomainTrustAccount, "INTERDOMAIN_TRUST_ACCOUNT"},
	{UACWorkstationTrustAccount, "WORKSTATION_TRUST_ACCOUNT"},
	{UACServerTrustAccount, "SERVER_TRUST_ACCOUNT"},
	{UACDontExpirePassword, "DONT_EXPIRE_PASSWORD"},
	{UACTrustedForDelegation, "TRUSTED_FOR_DELEGATION"},
	{UACNotDelegated, "NOT_DELEGATED"},
	{UACUseDESKeyOnly, "USE_DES_KEY_ONLY"},
	{UACDontRequirePreauth, "DONT_REQ_PREAUTH"},
	{UACTrustedToAuthForDelegation, "TRUSTED_TO_AUTH_FOR_DELEGATION"},
	{UACPartialSecretsAccount, "PARTIAL_SECRETS_ACCOUNT"},
}

// UACFlagNames lists the names of the known userAccountControl bits set in v, in bit order.
func UACFlagNames(v int64) []string {
	var out []string
	for _, f := range uacFlagNames {
		if v&f.bit != 0 {
			out = append(out, f.name)
		}
	}
	return out
}

func hasUAC(v, bit int64) bool { return v&bit != 0 }

// Kerberos encryption type bits of msDS-SupportedEncryptionTypes.
const (
	encDESCRC = 0x1
	encDESMD5 = 0x2
	encRC4    = 0x4
	encAES128 = 0x8
	encAES256 = 0x10
	encMask   = encDESCRC | encDESMD5 | encRC4 | encAES128 | encAES256
)

// desOnlyEncTypes reports whether msDS-SupportedEncryptionTypes allows only DES ciphers.
func desOnlyEncTypes(v int64) bool {
	kerb := v & encMask
	return kerb != 0 && kerb&^(encDESCRC|encDESMD5) == 0
}

// filetimeUnixOffset is the number of 100 ns intervals between 1601-01-01 and 1970-01-01.
const filetimeUnixOffset = 116444736000000000

// ParseFiletime converts a Windows FILETIME (100 ns intervals since 1601-01-01 UTC) into UTC.
// ok is false for 0 and 0x7FFFFFFFFFFFFFFF ("never"), negative, and unparsable values.
func ParseFiletime(raw string) (time.Time, bool) {
	v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || v <= 0 || v == math.MaxInt64 {
		return time.Time{}, false
	}
	rel := v - filetimeUnixOffset
	return time.Unix(rel/10_000_000, (rel%10_000_000)*100).UTC(), true
}

// parseGeneralizedTime parses the AD GeneralizedTime form "20240102030405.0Z" as UTC.
func parseGeneralizedTime(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if len(s) < 14 {
		return time.Time{}, false
	}
	t, err := time.ParseInLocation("20060102150405", s[:14], time.UTC)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// ageDays returns whole days between t and now; future times count as 0.
func ageDays(now, t time.Time) int {
	d := now.Sub(t)
	if d < 0 {
		return 0
	}
	return int(d.Hours() / 24)
}

var sidTextPattern = regexp.MustCompile(`^S-1-[0-9]{1,15}(-[0-9]{1,10}){1,15}$`)

// ParseSID decodes a binary objectSid (MS-DTYP 2.4.2.2). The textual S-1-... form is accepted too.
func ParseSID(raw []byte) (string, bool) {
	if len(raw) >= 4 && raw[0] == 'S' && raw[1] == '-' {
		s := string(raw)
		if sidTextPattern.MatchString(s) {
			return s, true
		}
		return "", false
	}
	if len(raw) < 8 || raw[0] != 1 {
		return "", false
	}
	count := int(raw[1])
	if count < 1 || count > 15 || len(raw) != 8+4*count {
		return "", false
	}
	var authority uint64
	for _, b := range raw[2:8] {
		authority = authority<<8 | uint64(b)
	}
	var sb strings.Builder
	sb.WriteString("S-1-")
	sb.WriteString(strconv.FormatUint(authority, 10))
	for i := 0; i < count; i++ {
		sb.WriteByte('-')
		sb.WriteString(strconv.FormatUint(uint64(binary.LittleEndian.Uint32(raw[8+4*i:])), 10))
	}
	return sb.String(), true
}

// validSID reports whether s is a well-formed textual SID.
func validSID(s string) bool { return sidTextPattern.MatchString(s) }

// splitSID returns the domain (or authority) prefix and the final relative identifier.
func splitSID(sid string) (prefix string, rid uint32, ok bool) {
	i := strings.LastIndexByte(sid, '-')
	if i <= 0 || !validSID(sid) {
		return "", 0, false
	}
	v, err := strconv.ParseUint(sid[i+1:], 10, 32)
	if err != nil {
		return "", 0, false
	}
	return sid[:i], uint32(v), true
}

// Well-known relative identifiers in a domain.
const (
	ridAdministrator          = 500
	ridKrbtgt                 = 502
	ridDomainAdmins           = 512
	ridDomainUsers            = 513
	ridDomainGuests           = 514
	ridDomainComputers        = 515
	ridDomainControllers      = 516
	ridSchemaAdmins           = 518
	ridEnterpriseAdmins       = 519
	ridGroupPolicyCreators    = 520
	ridReadOnlyDCs            = 521
	ridProtectedUsers         = 525
	ridKeyAdmins              = 526
	ridEnterpriseKeyAdmins    = 527
	firstNonBuiltinAccountRID = 1000
)

const builtinDomainSID = "S-1-5-32"

// broadPrincipals are well-known SIDs that cover every user, every computer, or anyone.
var broadPrincipals = map[string]string{
	"S-1-1-0":      "Everyone",
	"S-1-5-4":      "Interactive",
	"S-1-5-7":      "Anonymous Logon",
	"S-1-5-11":     "Authenticated Users",
	"S-1-5-32-545": "Users",
	"S-1-5-32-546": "Guests",
}

// broadDomainRIDs are domain groups that cover every user or computer.
var broadDomainRIDs = map[uint32]string{
	ridDomainUsers:     "Domain Users",
	ridDomainGuests:    "Domain Guests",
	ridDomainComputers: "Domain Computers",
}

func parseIntAttr(raw string) (int64, bool) {
	v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
