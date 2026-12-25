package ad

import (
	"context"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Synthetic directory used by the tests. Every name is fictional and every SID is made up.
const (
	testBase      = "DC=example,DC=com"
	testDomainSID = "S-1-5-21-1000000001-2000000002-3000000003"
	testTarget    = "ad:corp"
)

var testNow = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

func testDomainConfig() core.ADDomainConfig {
	return core.ADDomainConfig{
		ID:               "corp",
		LDAPURL:          "ldaps://dc01.example.com",
		BaseDN:           testBase,
		BindDN:           "svc_kyuu@example.com",
		PasswordVaultRef: "ad_corp_bind",
		PageSize:         2,
	}
}

// encodeSID is the inverse of ParseSID for test fixtures.
func encodeSID(sid string) []byte {
	parts := strings.Split(sid, "-")
	auth, _ := strconv.ParseUint(parts[2], 10, 64)
	subs := parts[3:]
	out := make([]byte, 8+4*len(subs))
	out[0] = 1
	out[1] = byte(len(subs))
	for i := 0; i < 6; i++ {
		out[2+i] = byte(auth >> (8 * (5 - i)))
	}
	for i, s := range subs {
		v, _ := strconv.ParseUint(s, 10, 32)
		binary.LittleEndian.PutUint32(out[8+4*i:], uint32(v))
	}
	return out
}

func filetime(t time.Time) string {
	return strconv.FormatInt(t.UnixNano()/100+filetimeUnixOffset, 10)
}

func daysAgo(n int) string { return filetime(testNow.Add(-time.Duration(n) * 24 * time.Hour)) }

func domSID(rid uint32) string { return fmt.Sprintf("%s-%d", testDomainSID, rid) }

func mkEntry(dn string, attrs map[string]any) Entry {
	e := Entry{DN: dn, Attrs: make(map[string][][]byte)}
	for k, v := range attrs {
		key := strings.ToLower(k)
		switch tv := v.(type) {
		case string:
			e.Attrs[key] = append(e.Attrs[key], []byte(tv))
		case []string:
			for _, s := range tv {
				e.Attrs[key] = append(e.Attrs[key], []byte(s))
			}
		case []byte:
			e.Attrs[key] = append(e.Attrs[key], tv)
		case int:
			e.Attrs[key] = append(e.Attrs[key], []byte(strconv.Itoa(tv)))
		case int64:
			e.Attrs[key] = append(e.Attrs[key], []byte(strconv.FormatInt(tv, 10)))
		default:
			panic(fmt.Sprintf("unsupported fixture value %T", v))
		}
	}
	return e
}

func userDN(name string) string { return "CN=" + name + ",CN=Users," + testBase }

func testUser(name string, rid uint32, uac int64, extra map[string]any) Entry {
	attrs := map[string]any{
		"sAMAccountName":     name,
		"objectSid":          encodeSID(domSID(rid)),
		"userAccountControl": uac,
		"primaryGroupID":     ridDomainUsers,
		"whenCreated":        "20200101000000.0Z",
		"lastLogonTimestamp": daysAgo(5),
		"pwdLastSet":         daysAgo(30),
	}
	for k, v := range extra {
		if v == nil {
			delete(attrs, k)
			continue
		}
		attrs[k] = v
	}
	return mkEntry(userDN(name), attrs)
}

func computerDN(name string) string {
	return "CN=" + strings.TrimSuffix(name, "$") + ",OU=Servers," + testBase
}

func testComputer(name string, rid uint32, uac int64, os string, extra map[string]any) Entry {
	host := strings.ToLower(strings.TrimSuffix(name, "$")) + ".example.com"
	attrs := map[string]any{
		"sAMAccountName":     name,
		"dNSHostName":        host,
		"objectSid":          encodeSID(domSID(rid)),
		"userAccountControl": uac,
		"primaryGroupID":     ridDomainComputers,
		"operatingSystem":    os,
	}
	for k, v := range extra {
		attrs[k] = v
	}
	return mkEntry(computerDN(name), attrs)
}

type testGroup struct {
	dn      string
	name    string
	sid     string
	members []string
}

// fakeDir is an in-memory directory. It honors requested attributes, paged results, and AD range
// retrieval of the member attribute, and records every request.
type fakeDir struct {
	domain    *Entry
	domainErr error
	users     []Entry
	computers []Entry
	groups    []testGroup
	rangeSize int
	memberErr map[string]error
	calls     []SearchRequest
}

func (f *fakeDir) Search(ctx context.Context, req SearchRequest) (SearchPage, error) {
	if err := ctx.Err(); err != nil {
		return SearchPage{}, err
	}
	f.calls = append(f.calls, req)
	if req.Scope == ScopeBase {
		if len(req.Attributes) == 1 && strings.HasPrefix(strings.ToLower(req.Attributes[0]), "member") {
			return f.members(req)
		}
		if !strings.EqualFold(req.BaseDN, testBase) {
			return SearchPage{}, &ResultError{Code: ResultNoSuchObject}
		}
		if f.domainErr != nil {
			return SearchPage{}, f.domainErr
		}
		if f.domain == nil {
			return SearchPage{}, nil
		}
		return SearchPage{Entries: []Entry{project(*f.domain, req.Attributes)}}, nil
	}
	var all []Entry
	switch req.Filter {
	case userFilter:
		all = f.users
	case computerFilter:
		all = f.computers
	case groupFilter:
		for _, g := range f.groups {
			all = append(all, mkEntry(g.dn, map[string]any{"sAMAccountName": g.name, "objectSid": encodeSID(g.sid)}))
		}
	default:
		return SearchPage{}, fmt.Errorf("unexpected filter %q", req.Filter)
	}
	return pageOf(all, req), nil
}

func (f *fakeDir) members(req SearchRequest) (SearchPage, error) {
	if err := f.memberErr[strings.ToLower(req.BaseDN)]; err != nil {
		return SearchPage{}, err
	}
	var g *testGroup
	for i := range f.groups {
		if strings.EqualFold(f.groups[i].dn, req.BaseDN) {
			g = &f.groups[i]
		}
	}
	if g == nil {
		return SearchPage{}, &ResultError{Code: ResultNoSuchObject}
	}
	e := Entry{DN: g.dn, Attrs: map[string][][]byte{}}
	if len(g.members) == 0 {
		return SearchPage{Entries: []Entry{e}}, nil
	}
	attr := strings.ToLower(req.Attributes[0])
	if f.rangeSize <= 0 || (attr == "member" && len(g.members) <= f.rangeSize) {
		for _, m := range g.members {
			e.Attrs["member"] = append(e.Attrs["member"], []byte(m))
		}
		return SearchPage{Entries: []Entry{e}}, nil
	}
	low := 0
	if attr != "member" {
		spec := strings.TrimPrefix(attr, "member;range=")
		l, _, _ := strings.Cut(spec, "-")
		low, _ = strconv.Atoi(l)
	}
	high := low + f.rangeSize - 1
	name := fmt.Sprintf("member;range=%d-%d", low, high)
	if high >= len(g.members)-1 {
		high = len(g.members) - 1
		name = fmt.Sprintf("member;range=%d-*", low)
	}
	for _, m := range g.members[low : high+1] {
		e.Attrs[name] = append(e.Attrs[name], []byte(m))
	}
	return SearchPage{Entries: []Entry{e}}, nil
}

// project keeps only the requested attributes, so a test fails if the collector reads an
// attribute it never asked for.
func project(e Entry, attrs []string) Entry {
	want := make(map[string]bool, len(attrs))
	for _, a := range attrs {
		want[strings.ToLower(a)] = true
	}
	out := Entry{DN: e.DN, Attrs: make(map[string][][]byte)}
	for k, v := range e.Attrs {
		if want[k] {
			out.Attrs[k] = v
		}
	}
	return out
}

func pageOf(all []Entry, req SearchRequest) SearchPage {
	projected := make([]Entry, len(all))
	for i, e := range all {
		projected[i] = project(e, req.Attributes)
	}
	if req.PageSize <= 0 {
		return SearchPage{Entries: projected}
	}
	off := 0
	if len(req.Cookie) > 0 {
		off, _ = strconv.Atoi(string(req.Cookie))
	}
	if off > len(projected) {
		off = len(projected)
	}
	end := off + req.PageSize
	if end > len(projected) {
		end = len(projected)
	}
	page := SearchPage{Entries: projected[off:end]}
	if end < len(projected) {
		page.Cookie = []byte(strconv.Itoa(end))
	}
	return page
}

// Group DNs of the fixture.
var (
	dnDomainAdmins = "CN=Domain Admins,CN=Users," + testBase
	dnTier0Ops     = "CN=Tier0 Ops,OU=Groups," + testBase
	dnEnterprise   = "CN=Enterprise Admins,CN=Users," + testBase
	dnSchema       = "CN=Schema Admins,CN=Users," + testBase
	dnAdmins       = "CN=Administrators,CN=Builtin," + testBase
	dnAccountOps   = "CN=Account Operators,CN=Builtin," + testBase
	dnBackupOps    = "CN=Backup Operators,CN=Builtin," + testBase
	dnServerOps    = "CN=Server Operators,CN=Builtin," + testBase
	dnPrintOps     = "CN=Print Operators,CN=Builtin," + testBase
	dnDnsAdmins    = "CN=DnsAdmins,CN=Users," + testBase
	dnGPCO         = "CN=Group Policy Creator Owners,CN=Users," + testBase
	dnProtected    = "CN=Protected Users,CN=Users," + testBase
	dnDomainUsers  = "CN=Domain Users,CN=Users," + testBase
	dnHelpdesk     = "CN=Helpdesk,OU=Groups," + testBase
	fspAuthUsers   = "CN=S-1-5-11,CN=ForeignSecurityPrincipals," + testBase
)

const uacNormal = UACNormalAccount

// insecureDir builds the main fixture: one domain with a hit for every rule.
func insecureDir() *fakeDir {
	domain := mkEntry(testBase, map[string]any{
		"objectSid":                 encodeSID(testDomainSID),
		"minPwdLength":              7,
		"lockoutThreshold":          0,
		"pwdProperties":             1,
		"ms-DS-MachineAccountQuota": 10,
	})
	return &fakeDir{
		domain: &domain,
		users: []Entry{
			testUser("Administrator", 500, uacNormal|UACDontExpirePassword, map[string]any{
				"adminCount": 1, "isCriticalSystemObject": "TRUE", "lastLogonTimestamp": daysAgo(400),
			}),
			testUser("Guest", 501, uacNormal|UACAccountDisable|UACPasswdNotRequired, map[string]any{"isCriticalSystemObject": "TRUE"}),
			testUser("krbtgt", 502, uacNormal|UACAccountDisable, map[string]any{
				"isCriticalSystemObject": "TRUE", "pwdLastSet": daysAgo(900), "servicePrincipalName": "kadmin/changepw",
				"lastLogonTimestamp": nil,
			}),
			testUser("alice.adm", 1105, uacNormal, map[string]any{"adminCount": 1, "userPrincipalName": "alice.adm@example.com"}),
			testUser("bob.adm", 1106, uacNormal|UACPasswdNotRequired, map[string]any{"adminCount": 1}),
			testUser("dave", 1107, uacNormal, map[string]any{"primaryGroupID": ridDomainAdmins, "lastLogonTimestamp": nil}),
			testUser("svc_sql", 1108, uacNormal|UACDontExpirePassword, map[string]any{
				"servicePrincipalName":          []string{"MSSQLSvc/sql01.example.com:1433", "MSSQLSvc/sql01.example.com"},
				"msDS-SupportedEncryptionTypes": 4,
			}),
			testUser("svc_backup", 1109, uacNormal|UACDontExpirePassword, map[string]any{
				"servicePrincipalName": "backup/bk01.example.com", "adminCount": 1, "pwdLastSet": daysAgo(800),
			}),
			testUser("legacy_app", 1110, uacNormal|UACDontRequirePreauth, nil),
			testUser("erin", 1111, uacNormal|UACEncryptedTextPwdAllowed, nil),
			testUser("frank", 1112, uacNormal|UACUseDESKeyOnly, nil),
			testUser("grace", 1113, uacNormal, map[string]any{"msDS-SupportedEncryptionTypes": 3}),
			testUser("henry.old", 1114, uacNormal, map[string]any{"adminCount": 1}),
			testUser("ivan", 1115, uacNormal|UACAccountDisable, map[string]any{"userPrincipalName": "ivan@example.org"}),
			testUser("judy", 1116, uacNormal, map[string]any{"userPrincipalName": "judy@example.com"}),
			testUser("kate.svc", 1117, uacNormal|UACTrustedForDelegation, nil),
			testUser("carol", 1118, uacNormal, nil),
			testUser("mallory.adm", 1119, uacNormal|UACDontRequirePreauth, map[string]any{
				"adminCount": 1, "lastLogonTimestamp": daysAgo(120),
			}),
			testUser("CHILD$", 1120, UACInterdomainTrustAccount|UACPasswdNotRequired, map[string]any{"adminCount": 1}),
		},
		computers: []Entry{
			testComputer("DC01$", 1000, UACServerTrustAccount|UACTrustedForDelegation, "Windows Server 2022 Datacenter",
				map[string]any{"primaryGroupID": ridDomainControllers}),
			testComputer("APP01$", 2001, UACWorkstationTrustAccount|UACTrustedForDelegation, "Windows Server 2019 Standard",
				map[string]any{"msLAPS-PasswordExpirationTime": daysAgo(-20)}),
			testComputer("WS01$", 2002, UACWorkstationTrustAccount, "Windows 11 Enterprise", nil),
			testComputer("WS02$", 2003, UACWorkstationTrustAccount, "Windows 10 Enterprise",
				map[string]any{"ms-Mcs-AdmPwdExpirationTime": daysAgo(-10)}),
			testComputer("LNX01$", 2004, UACWorkstationTrustAccount, "Ubuntu", nil),
			testComputer("OLDWS$", 2005, UACWorkstationTrustAccount|UACAccountDisable, "Windows 7 Professional", nil),
		},
		groups: []testGroup{
			{dn: dnDomainAdmins, name: "Domain Admins", sid: domSID(ridDomainAdmins), members: []string{userDN("alice.adm"), dnTier0Ops, userDN("Administrator")}},
			{dn: dnTier0Ops, name: "Tier0 Ops", sid: domSID(1150), members: []string{userDN("bob.adm"), dnDomainAdmins}},
			{dn: dnEnterprise, name: "Enterprise Admins", sid: domSID(ridEnterpriseAdmins), members: []string{userDN("Administrator")}},
			{dn: dnSchema, name: "Schema Admins", sid: domSID(ridSchemaAdmins), members: []string{userDN("Administrator")}},
			{dn: dnAdmins, name: "Administrators", sid: "S-1-5-32-544", members: []string{dnDomainAdmins, dnEnterprise, userDN("Administrator")}},
			{dn: dnAccountOps, name: "Account Operators", sid: "S-1-5-32-548", members: []string{userDN("mallory.adm")}},
			{dn: dnBackupOps, name: "Backup Operators", sid: "S-1-5-32-551", members: []string{userDN("svc_backup")}},
			{dn: dnServerOps, name: "Server Operators", sid: "S-1-5-32-549"},
			{dn: dnPrintOps, name: "Print Operators", sid: "S-1-5-32-550", members: []string{fspAuthUsers}},
			{dn: dnDnsAdmins, name: "DnsAdmins", sid: domSID(1101), members: []string{userDN("carol")}},
			{dn: dnGPCO, name: "Group Policy Creator Owners", sid: domSID(ridGroupPolicyCreators), members: []string{userDN("Administrator")}},
			{dn: dnProtected, name: "Protected Users", sid: domSID(ridProtectedUsers), members: []string{userDN("alice.adm")}},
			{dn: dnDomainUsers, name: "Domain Users", sid: domSID(ridDomainUsers)},
			{dn: dnHelpdesk, name: "Helpdesk", sid: domSID(1160), members: []string{userDN("judy")}},
		},
	}
}

// hardenedDir builds a domain that misses every domain-level rule.
func hardenedDir() *fakeDir {
	domain := mkEntry(testBase, map[string]any{
		"objectSid":                 encodeSID(testDomainSID),
		"minPwdLength":              14,
		"lockoutThreshold":          5,
		"pwdProperties":             1,
		"ms-DS-MachineAccountQuota": 0,
	})
	return &fakeDir{
		domain: &domain,
		users: []Entry{
			testUser("Administrator", 500, uacNormal, map[string]any{"adminCount": 1, "isCriticalSystemObject": "TRUE"}),
			testUser("krbtgt", 502, uacNormal|UACAccountDisable, map[string]any{"isCriticalSystemObject": "TRUE", "pwdLastSet": daysAgo(30)}),
			testUser("alice.adm", 1105, uacNormal, map[string]any{"adminCount": 1}),
		},
		computers: []Entry{
			testComputer("DC01$", 1000, UACServerTrustAccount|UACTrustedForDelegation, "Windows Server 2022 Datacenter",
				map[string]any{"primaryGroupID": ridDomainControllers}),
			testComputer("WS01$", 2002, UACWorkstationTrustAccount, "Windows 11 Enterprise",
				map[string]any{"msLAPS-PasswordExpirationTime": daysAgo(-20)}),
		},
		groups: []testGroup{
			{dn: dnDomainAdmins, name: "Domain Admins", sid: domSID(ridDomainAdmins), members: []string{userDN("alice.adm"), userDN("Administrator")}},
			{dn: dnAdmins, name: "Administrators", sid: "S-1-5-32-544", members: []string{dnDomainAdmins}},
			{dn: dnProtected, name: "Protected Users", sid: domSID(ridProtectedUsers), members: []string{userDN("alice.adm")}},
		},
	}
}

func collectFixture(dir *fakeDir) ([]core.Fact, error) {
	c := &Collector{Domain: testDomainConfig(), Searcher: dir, Now: func() time.Time { return testNow }}
	return c.Collect(context.Background())
}
