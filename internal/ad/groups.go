package ad

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// groupDef names one well-known group. Groups are matched by SID so localized directories work;
// DnsAdmins has no fixed RID and is matched by sAMAccountName.
type groupDef struct {
	key          string
	label        string
	builtinRID   uint32
	domainRID    uint32
	name         string
	inventory    bool // part of the privileged group inventory
	tier0        bool // full control of the domain or forest
	protected    bool // protected by AdminSDHolder (adminCount=1)
	defaultEmpty bool // expected to hold no member besides the built-in Administrator
}

// Group keys used in facts and findings.
const (
	GroupDomainAdmins     = "domain_admins"
	GroupEnterpriseAdmins = "enterprise_admins"
	GroupSchemaAdmins     = "schema_admins"
	GroupAdministrators   = "administrators"
	GroupAccountOperators = "account_operators"
	GroupBackupOperators  = "backup_operators"
	GroupServerOperators  = "server_operators"
	GroupPrintOperators   = "print_operators"
	GroupDnsAdmins        = "dns_admins"
	GroupGPCreatorOwners  = "group_policy_creator_owners"
	GroupProtectedUsers   = "protected_users"
)

var groupDefs = []groupDef{
	{key: GroupDomainAdmins, label: "Domain Admins", domainRID: ridDomainAdmins, inventory: true, tier0: true, protected: true},
	{key: GroupEnterpriseAdmins, label: "Enterprise Admins", domainRID: ridEnterpriseAdmins, inventory: true, tier0: true, protected: true},
	{key: GroupSchemaAdmins, label: "Schema Admins", domainRID: ridSchemaAdmins, inventory: true, tier0: true, protected: true, defaultEmpty: true},
	{key: GroupAdministrators, label: "Administrators", builtinRID: 544, inventory: true, tier0: true, protected: true},
	{key: GroupAccountOperators, label: "Account Operators", builtinRID: 548, inventory: true, protected: true, defaultEmpty: true},
	{key: GroupBackupOperators, label: "Backup Operators", builtinRID: 551, inventory: true, protected: true, defaultEmpty: true},
	{key: GroupServerOperators, label: "Server Operators", builtinRID: 549, inventory: true, protected: true, defaultEmpty: true},
	{key: GroupPrintOperators, label: "Print Operators", builtinRID: 550, inventory: true, protected: true, defaultEmpty: true},
	{key: GroupDnsAdmins, label: "DnsAdmins", name: "dnsadmins", inventory: true, defaultEmpty: true},
	{key: GroupGPCreatorOwners, label: "Group Policy Creator Owners", domainRID: ridGroupPolicyCreators, inventory: true},
	{key: "replicator", label: "Replicator", builtinRID: 552, protected: true},
	{key: "domain_controllers", label: "Domain Controllers", domainRID: ridDomainControllers, protected: true},
	{key: "read_only_domain_controllers", label: "Read-only Domain Controllers", domainRID: ridReadOnlyDCs, protected: true},
	{key: "key_admins", label: "Key Admins", domainRID: ridKeyAdmins, protected: true},
	{key: "enterprise_key_admins", label: "Enterprise Key Admins", domainRID: ridEnterpriseKeyAdmins, protected: true},
	{key: GroupProtectedUsers, label: "Protected Users", domainRID: ridProtectedUsers},
}

// groupLabel returns the English label of a group key.
func groupLabel(key string) string {
	for _, d := range groupDefs {
		if d.key == key {
			return d.label
		}
	}
	return key
}

// Expansion limits.
const (
	maxGroupReads   = 2000
	memberSampleCap = 50
	nestedSampleCap = 20
)

type expansion struct {
	users      map[string]*userObj
	computers  map[string]*computerObj
	nested     map[string]*groupObj
	foreign    map[string]bool
	broad      map[string]bool
	unresolved int
}

type expander struct {
	snap      *snapshot
	searcher  Searcher
	cache     map[string][]string
	reads     int
	truncated bool
}

func newExpander(s *snapshot, searcher Searcher) *expander {
	return &expander{snap: s, searcher: searcher, cache: make(map[string][]string)}
}

// resolve finds the group object for a definition, or nil when the directory has none.
func (s *snapshot) resolve(def groupDef) *groupObj {
	switch {
	case def.builtinRID != 0:
		return s.groupsBySID[builtinDomainSID+"-"+strconv.FormatUint(uint64(def.builtinRID), 10)]
	case def.domainRID != 0:
		if s.domainSID == "" {
			return nil
		}
		return s.groupsBySID[s.domainSID+"-"+strconv.FormatUint(uint64(def.domainRID), 10)]
	case def.name != "":
		return s.groupsByName[def.name]
	}
	return nil
}

// members returns the member DNs of g, reading each group at most once.
func (x *expander) members(ctx context.Context, g *groupObj) ([]string, error) {
	if m, ok := x.cache[g.dnKey]; ok {
		return m, nil
	}
	if x.reads >= maxGroupReads {
		x.truncated = true
		return nil, nil
	}
	x.reads++
	m, err := readMembers(ctx, x.searcher, g.dn)
	if err != nil {
		if degradable(err) {
			x.snap.degraded["membership_unreadable"] = true
			x.cache[g.dnKey] = nil
			return nil, nil
		}
		return nil, fmt.Errorf("ad: read members of %s: %w", cleanText(g.name, maxNameLen), err)
	}
	x.cache[g.dnKey] = m
	return m, nil
}

// expand computes the effective members of root: nested groups are followed (cycles are visited
// once) and accounts whose primaryGroupID points at any visited domain group are included.
func (x *expander) expand(ctx context.Context, root *groupObj) (*expansion, error) {
	exp := &expansion{
		users:     make(map[string]*userObj),
		computers: make(map[string]*computerObj),
		nested:    make(map[string]*groupObj),
		foreign:   make(map[string]bool),
		broad:     make(map[string]bool),
	}
	visited := map[string]bool{root.dnKey: true}
	queue := []*groupObj{root}
	for len(queue) > 0 {
		g := queue[0]
		queue = queue[1:]
		if g != root {
			if label, ok := x.snap.broadLabel(g.sid); ok {
				exp.broad[label] = true
			}
		}
		members, err := x.members(ctx, g)
		if err != nil {
			return nil, err
		}
		for _, m := range members {
			key := strings.ToLower(strings.TrimSpace(m))
			if u := x.snap.usersByDN[key]; u != nil {
				exp.users[u.sid] = u
				continue
			}
			if c := x.snap.computersByDN[key]; c != nil {
				exp.computers[c.sid] = c
				continue
			}
			if ng := x.snap.groupsByDN[key]; ng != nil {
				if !visited[key] {
					visited[key] = true
					exp.nested[key] = ng
					queue = append(queue, ng)
				}
				continue
			}
			if sid, ok := foreignSID(m); ok {
				exp.foreign[sid] = true
				if label, ok := broadPrincipals[sid]; ok {
					exp.broad[label] = true
				}
				continue
			}
			exp.unresolved++
		}
		if g.prefix == x.snap.domainSID && g.rid != 0 {
			for _, u := range x.snap.usersByPrimary[g.rid] {
				exp.users[u.sid] = u
			}
			for _, c := range x.snap.computersByPrimary[g.rid] {
				exp.computers[c.sid] = c
			}
		}
	}
	return exp, nil
}

// broadLabel names a group that covers every user or computer.
func (s *snapshot) broadLabel(sid string) (string, bool) {
	if label, ok := broadPrincipals[sid]; ok {
		return label, true
	}
	prefix, rid, ok := splitSID(sid)
	if ok && prefix == s.domainSID {
		if label, ok := broadDomainRIDs[rid]; ok {
			return label, true
		}
	}
	return "", false
}

// groupSummary is the reduced view of one privileged group kept in an ad.group fact.
type groupSummary struct {
	def          groupDef
	group        *groupObj
	memberNames  []string
	memberCount  int
	nonDefault   int // enabled ones besides the built-in Administrator
	enabledCount int
	nestedNames  []string
	nestedCount  int
	foreignCount int
	broad        []string
	unresolved   int
	truncated    bool
}

func summarize(def groupDef, g *groupObj, exp *expansion) groupSummary {
	sum := groupSummary{def: def, group: g}
	var names []string
	for _, u := range exp.users {
		names = append(names, u.name)
		if u.enabled() {
			sum.enabledCount++
			if u.rid != ridAdministrator {
				sum.nonDefault++
			}
		}
	}
	for _, c := range exp.computers {
		names = append(names, c.name)
		if c.enabled() {
			sum.enabledCount++
			sum.nonDefault++
		}
	}
	sum.memberCount = len(names)
	sortFold(names)
	if len(names) > memberSampleCap {
		names = names[:memberSampleCap]
		sum.truncated = true
	}
	sum.memberNames = names
	var nested []string
	for _, ng := range exp.nested {
		nested = append(nested, ng.name)
	}
	sum.nestedCount = len(nested)
	sortFold(nested)
	if len(nested) > nestedSampleCap {
		nested = nested[:nestedSampleCap]
	}
	sum.nestedNames = nested
	sum.foreignCount = len(exp.foreign)
	sum.broad = sortedKeys(exp.broad)
	sum.unresolved = exp.unresolved
	return sum
}

// sortFold sorts case-insensitively with a byte-order tie break, so output is stable.
func sortFold(v []string) {
	sort.Slice(v, func(i, j int) bool {
		li, lj := strings.ToLower(v[i]), strings.ToLower(v[j])
		if li != lj {
			return li < lj
		}
		return v[i] < v[j]
	})
}
