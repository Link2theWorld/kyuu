package ad

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Collector and fact identifiers.
const (
	CollectorID      = "ad.ldap"
	FactKindDomain   = "ad.domain"
	FactKindGroup    = "ad.group"
	FactKindUser     = "ad.user"
	FactKindComputer = "ad.computer"
)

// Attributes requested from the directory. Secret attributes (unicodePwd, LAPS passwords,
// supplemental credentials) are never requested.
var (
	domainAttributes = []string{
		"objectSid", "minPwdLength", "maxPwdAge", "lockoutThreshold", "pwdProperties", "ms-DS-MachineAccountQuota",
	}
	userAttributes = []string{
		"sAMAccountName", "userPrincipalName", "objectSid", "userAccountControl", "lastLogonTimestamp",
		"pwdLastSet", "accountExpires", "whenCreated", "servicePrincipalName", "adminCount", "primaryGroupID",
		"isCriticalSystemObject", "msDS-SupportedEncryptionTypes",
	}
	computerAttributes = []string{
		"sAMAccountName", "dNSHostName", "objectSid", "userAccountControl", "primaryGroupID",
		"operatingSystem", "ms-Mcs-AdmPwdExpirationTime", "msLAPS-PasswordExpirationTime",
	}
	groupAttributes = []string{"sAMAccountName", "objectSid"}
)

// Search filters.
const (
	userFilter     = "(&(objectCategory=person)(objectClass=user))"
	computerFilter = "(objectCategory=computer)"
	groupFilter    = "(objectCategory=group)"
)

// domainPasswordStoreCleartext is the pwdProperties bit DOMAIN_PASSWORD_STORE_CLEARTEXT.
const (
	domainPasswordComplex        = 0x1
	domainPasswordStoreCleartext = 0x10
	lapsSampleCap                = 25
	spnServiceCap                = 10
)

// Collector reads one domain through a Searcher and reduces it to facts.
type Collector struct {
	Domain   core.ADDomainConfig
	Searcher Searcher
	Now      func() time.Time
}

func (c *Collector) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

type userObj struct {
	dnKey        string
	name         string
	upn          string
	sid          string
	rid          uint32
	uac          int64
	lastLogon    time.Time
	hasLastLogon bool
	pwdSet       time.Time
	hasPwdSet    bool
	expires      time.Time // zero when it never does
	created      time.Time
	hasCreated   bool
	spnCount     int
	spnServices  []string
	adminCount   int64
	primaryGroup uint32
	critical     bool
	encTypes     int64
	hasEncTypes  bool

	privGroups       map[string]bool
	tier0            bool
	protectedMember  bool
	inProtectedUsers bool
}

func (u *userObj) enabled() bool { return !hasUAC(u.uac, UACAccountDisable) }

type computerObj struct {
	dnKey        string
	name         string
	host         string
	sid          string
	rid          uint32
	uac          int64
	primaryGroup uint32
	os           string
	laps         bool
}

func (c *computerObj) enabled() bool { return !hasUAC(c.uac, UACAccountDisable) }

func (c *computerObj) domainController() bool {
	return c.primaryGroup == ridDomainControllers || c.primaryGroup == ridReadOnlyDCs ||
		hasUAC(c.uac, UACServerTrustAccount) || hasUAC(c.uac, UACPartialSecretsAccount)
}

type groupObj struct {
	dn     string
	dnKey  string
	name   string
	sid    string
	prefix string
	rid    uint32
}

type policyInfo struct {
	known      bool
	minLength  int64
	lockout    int64
	maxAge     int64 // days until a password expires, 0 when it never does
	maxAgeRead bool
	complexity bool
	reversible bool
	maqKnown   bool
	maq        int64
}

type snapshot struct {
	domainDNS          string
	domainSID          string
	policy             policyInfo
	users              []*userObj
	computers          []*computerObj
	usersByDN          map[string]*userObj
	computersByDN      map[string]*computerObj
	groupsByDN         map[string]*groupObj
	groupsBySID        map[string]*groupObj
	groupsByName       map[string]*groupObj
	usersByPrimary     map[uint32][]*userObj
	computersByPrimary map[uint32][]*computerObj
	summaries          []groupSummary
	unresolvedGroups   []string
	protectedUsers     bool
	degraded           map[string]bool
}

// Collect runs the searches and returns ad.domain, ad.group, ad.user, and ad.computer facts.
func (c *Collector) Collect(ctx context.Context) ([]core.Fact, error) {
	snap, err := c.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	return snap.facts(c.Domain, c.now()), nil
}

func (c *Collector) snapshot(ctx context.Context) (*snapshot, error) {
	if c.Searcher == nil {
		return nil, errors.New("ad: nil searcher")
	}
	base := strings.TrimSpace(c.Domain.BaseDN)
	pageSize := c.Domain.EffectivePageSize()
	s := &snapshot{
		domainDNS:          domainDNSName(base),
		usersByDN:          make(map[string]*userObj),
		computersByDN:      make(map[string]*computerObj),
		groupsByDN:         make(map[string]*groupObj),
		groupsBySID:        make(map[string]*groupObj),
		groupsByName:       make(map[string]*groupObj),
		usersByPrimary:     make(map[uint32][]*userObj),
		computersByPrimary: make(map[uint32][]*computerObj),
		degraded:           make(map[string]bool),
	}

	res, err := c.Searcher.Search(ctx, SearchRequest{
		BaseDN: domainDN(base), Scope: ScopeBase, Filter: "(objectClass=*)", Attributes: domainAttributes,
	})
	switch {
	case err == nil && len(res.Entries) > 0:
		s.readDomain(res.Entries[0])
	case err == nil || degradable(err):
		s.degraded["domain_object_unreadable"] = true
	default:
		return nil, fmt.Errorf("ad: read domain object: %w", err)
	}

	users, err := searchAll(ctx, c.Searcher, SearchRequest{
		BaseDN: base, Scope: ScopeSubtree, Filter: userFilter, Attributes: userAttributes, PageSize: pageSize,
	})
	if err != nil {
		return nil, fmt.Errorf("ad: search users: %w", err)
	}
	computers, err := searchAll(ctx, c.Searcher, SearchRequest{
		BaseDN: base, Scope: ScopeSubtree, Filter: computerFilter, Attributes: computerAttributes, PageSize: pageSize,
	})
	if err != nil {
		return nil, fmt.Errorf("ad: search computers: %w", err)
	}
	groups, err := searchAll(ctx, c.Searcher, SearchRequest{
		BaseDN: base, Scope: ScopeSubtree, Filter: groupFilter, Attributes: groupAttributes, PageSize: pageSize,
	})
	if err != nil {
		return nil, fmt.Errorf("ad: search groups: %w", err)
	}

	for _, e := range users {
		s.addUser(e)
	}
	if s.domainSID == "" {
		s.domainSID = inferDomainSID(s.users)
	}
	for _, e := range computers {
		s.addComputer(e)
	}
	for _, e := range groups {
		s.addGroup(e)
	}
	sort.Slice(s.users, func(i, j int) bool { return s.users[i].sid < s.users[j].sid })
	sort.Slice(s.computers, func(i, j int) bool { return s.computers[i].sid < s.computers[j].sid })
	for _, u := range s.users {
		if u.primaryGroup != 0 {
			s.usersByPrimary[u.primaryGroup] = append(s.usersByPrimary[u.primaryGroup], u)
		}
	}
	for _, cm := range s.computers {
		if cm.primaryGroup != 0 {
			s.computersByPrimary[cm.primaryGroup] = append(s.computersByPrimary[cm.primaryGroup], cm)
		}
	}

	if err := s.expandGroups(ctx, c.Searcher); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *snapshot) readDomain(e Entry) {
	if sid, ok := ParseSID(e.raw("objectsid")); ok {
		s.domainSID = sid
	}
	minLen, okMin := parseIntAttr(e.str("minpwdlength"))
	lockout, okLock := parseIntAttr(e.str("lockoutthreshold"))
	if okMin && okLock {
		props, _ := parseIntAttr(e.str("pwdproperties"))
		s.policy.known = true
		s.policy.minLength = minLen
		s.policy.lockout = lockout
		s.policy.complexity = props&domainPasswordComplex != 0
		s.policy.reversible = props&domainPasswordStoreCleartext != 0
	} else {
		s.degraded["password_policy_unreadable"] = true
	}
	// Active Directory holds times as negative counts of 100 ns.
	if age, ok := parseIntAttr(e.str("maxpwdage")); ok {
		s.policy.maxAgeRead = true
		if age != math.MinInt64 {
			s.policy.maxAge = -age / int64(24*time.Hour/100)
		}
	}
	if maq, ok := parseIntAttr(e.str("ms-ds-machineaccountquota")); ok {
		s.policy.maqKnown = true
		s.policy.maq = maq
	} else {
		s.degraded["machine_account_quota_unreadable"] = true
	}
}

func (s *snapshot) addUser(e Entry) {
	sid, ok := ParseSID(e.raw("objectsid"))
	if !ok {
		return
	}
	_, rid, _ := splitSID(sid)
	u := &userObj{
		dnKey:      strings.ToLower(strings.TrimSpace(e.DN)),
		name:       cleanText(e.str("samaccountname"), maxNameLen),
		upn:        strings.ToLower(cleanText(e.str("userprincipalname"), maxUPNLen)),
		sid:        sid,
		rid:        rid,
		privGroups: make(map[string]bool),
	}
	if u.name == "" {
		u.name = sid
	}
	u.uac, _ = parseIntAttr(e.str("useraccountcontrol"))
	u.lastLogon, u.hasLastLogon = ParseFiletime(e.str("lastlogontimestamp"))
	u.pwdSet, u.hasPwdSet = ParseFiletime(e.str("pwdlastset"))
	u.expires, _ = ParseFiletime(e.str("accountexpires"))
	u.created, u.hasCreated = parseGeneralizedTime(e.str("whencreated"))
	spns := e.strs("serviceprincipalname")
	u.spnCount = len(spns)
	u.spnServices = spnServices(spns)
	u.adminCount, _ = parseIntAttr(e.str("admincount"))
	if pg, ok := parseIntAttr(e.str("primarygroupid")); ok && pg > 0 && pg <= 0xFFFFFFFF {
		u.primaryGroup = uint32(pg)
	}
	u.critical = strings.EqualFold(strings.TrimSpace(e.str("iscriticalsystemobject")), "TRUE")
	u.encTypes, u.hasEncTypes = parseIntAttr(e.str("msds-supportedencryptiontypes"))
	s.users = append(s.users, u)
	if u.dnKey != "" {
		s.usersByDN[u.dnKey] = u
	}
}

func spnServices(spns []string) []string {
	set := make(map[string]bool)
	for _, spn := range spns {
		class, _, _ := strings.Cut(spn, "/")
		if class = cleanText(class, 32); class != "" {
			set[class] = true
		}
	}
	out := sortedKeys(set)
	if len(out) > spnServiceCap {
		out = out[:spnServiceCap]
	}
	return out
}

func (s *snapshot) addComputer(e Entry) {
	sid, ok := ParseSID(e.raw("objectsid"))
	if !ok {
		return
	}
	_, rid, _ := splitSID(sid)
	c := &computerObj{
		dnKey: strings.ToLower(strings.TrimSpace(e.DN)),
		name:  cleanText(e.str("samaccountname"), maxNameLen),
		host:  strings.ToLower(cleanText(e.str("dnshostname"), maxHostLen)),
		sid:   sid,
		rid:   rid,
		os:    cleanText(e.str("operatingsystem"), maxOSLen),
		laps:  e.has("ms-mcs-admpwdexpirationtime") || e.has("mslaps-passwordexpirationtime"),
	}
	if c.name == "" {
		c.name = sid
	}
	if c.host == "" {
		c.host = strings.TrimSuffix(c.name, "$")
	}
	c.uac, _ = parseIntAttr(e.str("useraccountcontrol"))
	if pg, ok := parseIntAttr(e.str("primarygroupid")); ok && pg > 0 && pg <= 0xFFFFFFFF {
		c.primaryGroup = uint32(pg)
	}
	s.computers = append(s.computers, c)
	if c.dnKey != "" {
		s.computersByDN[c.dnKey] = c
	}
}

func (s *snapshot) addGroup(e Entry) {
	sid, ok := ParseSID(e.raw("objectsid"))
	if !ok {
		return
	}
	prefix, rid, _ := splitSID(sid)
	g := &groupObj{
		dn:     strings.TrimSpace(e.DN),
		dnKey:  strings.ToLower(strings.TrimSpace(e.DN)),
		name:   cleanText(e.str("samaccountname"), maxNameLen),
		sid:    sid,
		prefix: prefix,
		rid:    rid,
	}
	if g.name == "" {
		g.name = sid
	}
	if g.dnKey == "" {
		return
	}
	s.groupsByDN[g.dnKey] = g
	if cur, ok := s.groupsBySID[sid]; !ok || g.dnKey < cur.dnKey {
		s.groupsBySID[sid] = g
	}
	lname := strings.ToLower(g.name)
	if cur, ok := s.groupsByName[lname]; !ok || g.dnKey < cur.dnKey {
		s.groupsByName[lname] = g
	}
}

// inferDomainSID picks the most common S-1-5-21 prefix among user SIDs when the domain object
// could not be read.
func inferDomainSID(users []*userObj) string {
	counts := make(map[string]int)
	for _, u := range users {
		if prefix, _, ok := splitSID(u.sid); ok && strings.HasPrefix(prefix, "S-1-5-21-") {
			counts[prefix]++
		}
	}
	best, bestN := "", 0
	for p, n := range counts {
		if n > bestN || (n == bestN && p < best) {
			best, bestN = p, n
		}
	}
	return best
}

func (s *snapshot) expandGroups(ctx context.Context, searcher Searcher) error {
	x := newExpander(s, searcher)
	for _, def := range groupDefs {
		g := s.resolve(def)
		if g == nil {
			if def.inventory || def.key == GroupProtectedUsers {
				s.unresolvedGroups = append(s.unresolvedGroups, def.key)
			}
			continue
		}
		exp, err := x.expand(ctx, g)
		if err != nil {
			return err
		}
		for _, u := range exp.users {
			if def.inventory {
				u.privGroups[def.key] = true
			}
			if def.tier0 {
				u.tier0 = true
			}
			if def.protected {
				u.protectedMember = true
			}
			if def.key == GroupProtectedUsers {
				u.inProtectedUsers = true
			}
		}
		if def.key == GroupProtectedUsers {
			s.protectedUsers = true
		}
		if def.inventory {
			s.summaries = append(s.summaries, summarize(def, g, exp))
		}
	}
	if x.truncated {
		s.degraded["membership_truncated"] = true
	}
	return nil
}

// facts reduces the snapshot to the fields the rules need.
func (s *snapshot) facts(d core.ADDomainConfig, now time.Time) []core.Fact {
	target := d.TargetID()
	id := strings.TrimSpace(d.ID)
	var out []core.Fact
	add := func(kind, key string, data map[string]any) {
		data["domain_id"] = id
		if s.domainDNS != "" {
			data["domain"] = s.domainDNS
		}
		f := core.NewFact(CollectorID, target, kind, key, data)
		f.CollectedAt = now
		out = append(out, f)
	}

	add(FactKindDomain, "domain", s.domainData(now))

	for _, sum := range s.summaries {
		add(FactKindGroup, sum.def.key, map[string]any{
			"group_key":                sum.def.key,
			"group_label":              sum.def.label,
			"group_name":               sum.group.name,
			"group_sid":                sum.group.sid,
			"tier0":                    sum.def.tier0,
			"default_empty":            sum.def.defaultEmpty,
			"member_count":             sum.memberCount,
			"enabled_member_count":     sum.enabledCount,
			"non_default_member_count": sum.nonDefault,
			"member_user":              sum.memberNames,
			"member_truncated":         sum.truncated,
			"nested_group_count":       sum.nestedCount,
			"nested_group_name":        sum.nestedNames,
			"foreign_member_count":     sum.foreignCount,
			"broad_principal":          sum.broad,
			"unresolved_member_count":  sum.unresolved,
		})
	}

	for _, u := range s.users {
		if !u.relevant() {
			continue
		}
		add(FactKindUser, u.sid, u.data(now))
	}

	for _, c := range s.computers {
		if !c.enabled() || c.domainController() || !hasUAC(c.uac, UACTrustedForDelegation) {
			continue
		}
		add(FactKindComputer, c.sid, map[string]any{
			"hostname":                 c.host,
			"account_name":             c.name,
			"sid":                      c.sid,
			"rid":                      int(c.rid),
			"enabled":                  true,
			"uac":                      c.uac,
			"uac_flags":                UACFlagNames(c.uac),
			"domain_controller":        false,
			"unconstrained_delegation": true,
			"os":                       c.os,
		})
	}
	return out
}

func (s *snapshot) domainData(now time.Time) map[string]any {
	enabledUsers := 0
	for _, u := range s.users {
		if u.enabled() {
			enabledUsers++
		}
	}
	data := map[string]any{
		"domain_sid":            s.domainSID,
		"users_total":           len(s.users),
		"users_enabled":         enabledUsers,
		"computers_total":       len(s.computers),
		"policy_known":          s.policy.known,
		"maq_known":             s.policy.maqKnown,
		"protected_users_found": s.protectedUsers,
		"krbtgt_found":          false,
		"krbtgt_age_days":       -1,
	}
	if s.policy.known {
		data["policy_min_length"] = int(s.policy.minLength)
		data["policy_lockout_threshold"] = int(s.policy.lockout)
		data["policy_complexity"] = s.policy.complexity
		data["policy_reversible"] = s.policy.reversible
	}
	if s.policy.maxAgeRead {
		data["policy_max_age_days"] = int(s.policy.maxAge)
	}
	if s.policy.maqKnown {
		data["machine_account_quota"] = int(s.policy.maq)
	}
	for _, u := range s.users {
		if u.rid != ridKrbtgt {
			continue
		}
		if prefix, _, _ := splitSID(u.sid); s.domainSID != "" && prefix != s.domainSID {
			continue
		}
		data["krbtgt_found"] = true
		data["krbtgt_sid"] = u.sid
		if u.hasPwdSet {
			data["krbtgt_age_days"] = ageDays(now, u.pwdSet)
		}
		break
	}

	eligible, missing := 0, 0
	var sample []string
	for _, c := range s.computers {
		if !c.enabled() || c.domainController() || !strings.Contains(strings.ToLower(c.os), "windows") {
			continue
		}
		eligible++
		if !c.laps {
			missing++
			sample = append(sample, c.host)
		}
	}
	sortFold(sample)
	if len(sample) > lapsSampleCap {
		sample = sample[:lapsSampleCap]
	}
	data["laps_eligible_count"] = eligible
	data["laps_missing_count"] = missing
	data["laps_missing_host"] = sample

	unresolved := append([]string(nil), s.unresolvedGroups...)
	sort.Strings(unresolved)
	data["unresolved_groups"] = unresolved
	data["degraded_checks"] = sortedKeys(s.degraded)
	return data
}

// relevant reports whether any rule reads this account. Disabled ordinary accounts are kept
// (name only) for the offboarded-identity correlation.
func (u *userObj) relevant() bool {
	if !u.enabled() {
		return u.rid >= firstNonBuiltinAccountRID && !u.critical && !strings.HasSuffix(u.name, "$")
	}
	return len(u.privGroups) > 0 || u.protectedMember || u.adminCount == 1 || u.spnCount > 0 ||
		hasUAC(u.uac, UACDontRequirePreauth|UACEncryptedTextPwdAllowed|UACUseDESKeyOnly|UACTrustedForDelegation) ||
		(u.hasEncTypes && desOnlyEncTypes(u.encTypes))
}

func (u *userObj) data(now time.Time) map[string]any {
	if !u.enabled() {
		data := map[string]any{
			"username":               u.name,
			"sid":                    u.sid,
			"rid":                    int(u.rid),
			"enabled":                false,
			"uac":                    u.uac,
			"critical_system_object": u.critical,
		}
		if u.upn != "" {
			data["upn_user"] = u.upn
		}
		return data
	}
	days := func(ok bool, t time.Time) int {
		if !ok {
			return -1
		}
		return ageDays(now, t)
	}
	enc := int64(-1)
	if u.hasEncTypes {
		enc = u.encTypes
	}
	data := map[string]any{
		"username":               u.name,
		"sid":                    u.sid,
		"rid":                    int(u.rid),
		"enabled":                u.enabled(),
		"expired":                !u.expires.IsZero() && u.expires.Before(now),
		"uac":                    u.uac,
		"uac_flags":              UACFlagNames(u.uac),
		"privileged":             len(u.privGroups) > 0,
		"privileged_groups":      sortedKeys(u.privGroups),
		"tier0":                  u.tier0,
		"protected_group_member": u.protectedMember,
		"protected_users_member": u.inProtectedUsers,
		"admin_count":            int(u.adminCount),
		"spn_count":              u.spnCount,
		"last_logon_age_days":    days(u.hasLastLogon, u.lastLogon),
		"password_age_days":      days(u.hasPwdSet, u.pwdSet),
		"created_age_days":       days(u.hasCreated, u.created),
		"critical_system_object": u.critical,
		"kerberos_enc_types":     enc,
	}
	if len(u.spnServices) > 0 {
		data["spn_service"] = u.spnServices
	}
	if u.upn != "" {
		data["upn_user"] = u.upn
	}
	return data
}
