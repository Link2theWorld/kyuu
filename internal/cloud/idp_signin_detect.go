package cloud

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Fact kinds of sign-in log detections. Each fact is one detection with counts; events are not kept.
const (
	FactKindSignInSpray        = "idp.sign_in.password_spray"
	FactKindSignInAfterSpray   = "idp.sign_in.after_spray"
	FactKindSPSignInAfterFail  = "idp.sign_in.service_principal_after_failures"
	FactKindSPSharedSource     = "idp.sign_in.service_principals_one_source"
	FactKindAppCredentialAdded = "idp.sign_in.app_credential_added"
	signInFactKindPrefix       = "idp.sign_in."
	maxListedItems             = 20
	maxSignInFactsPerKind      = 100
	signInOutcomeSignedIn      = "signed_in"
	signInOutcomeAccepted      = "accepted_then_stopped"
	sprayScopeSource           = "source"
	sprayScopeClient           = "client"
	sprayScopeNetwork          = "network"
	sprayPaceBurst             = "burst"
	sprayPaceHourly            = "hourly"
	sprayPaceSlow              = "slow"
	unknownValue               = "Unknown"
)

// Fixed detection parameters. None comes from a report; each separates a spray from ordinary sign-ins.
const (
	// A user who mistypes a password and then signs in does so within minutes.
	typoRecovery = 10 * time.Minute
	// A device with an old saved password repeats it for hours. Four failures over an hour from an address
	// where the same user also signs in is that device.
	staleMinFailures = 4
	staleMinSpan     = time.Hour
	// An office, VPN, or load balancer address has many users who sign in normally; a spray source has far
	// more users it fails on than users it signs in. Ten users and one in four are KYUU's own numbers.
	sharedMinUsers       = 10
	sharedFailuresPerOK  = 4
	outageFailuresPerOK  = 2                // half of the failing users sign in later: an outage, not a spray
	burstPause           = 30 * time.Second // a longer pause starts a new burst
	burstPauseGapFactor  = 5
	distributedMinSpan   = 2 * time.Hour
	distributedMaxTries  = 2 // attempts per user on average
	spHomeMinSignIns     = 3 // sign-ins from one other network that establish where a service principal runs
	spHomeMinSpan        = time.Hour
	spMaxNetworks        = 2         // more networks than this is roaming automation
	spHistoryPartOfRange = 2         // an address is new when it first appears in the last half of the lookback
	clientNewAfter       = time.Hour // log time before the attack needed to call its client new
)

type signInOutcome uint8

const (
	signInFailed    signInOutcome = iota + 1
	signInAccepted                // the password was correct, another control stopped the sign-in
	signInSucceeded               // session issued
)

// Entra ID error codes: https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes and
// https://login.microsoftonline.com/error?code=500121. Conditional Access decides after the password was accepted:
// https://learn.microsoft.com/en-us/entra/identity/conditional-access/overview
var (
	entraFailures = map[string]bool{
		"50126": true, // invalid username or password
		"50053": true, // locked, or blocked because the address is malicious
		"50034": true, // user not in the directory
		"50056": true, // no password for this user
		"50057": true, // user disabled
		"50064": true, // credential validation failed
	}
	entraAccepted = map[string]bool{
		"50055":  true, // password expired
		"50144":  true, // Active Directory password expired
		"50072":  true, // must enroll for a second factor
		"50074":  true, // did not pass the MFA challenge
		"50076":  true, // must use MFA
		"50079":  true, // must register for MFA
		"50105":  true, // user not assigned to the application
		"50142":  true, // Conditional Access requires a new password
		"50158":  true, // external challenge not satisfied
		"53000":  true, // Conditional Access requires a compliant device
		"53001":  true, // Conditional Access requires a joined device
		"53002":  true, // Conditional Access requires an approved application
		"53003":  true, // blocked by Conditional Access
		"53004":  true, // must register for MFA, blocked due to risk
		"500121": true, // did not answer the MFA prompt
		"530032": true, // blocked by a security policy of the tenant
	}
	entraSecretFailures = map[string]bool{
		"7000215": true, // invalid client secret
		"7000222": true, // expired client secret
	}
)

func entraOutcome(code string) signInOutcome {
	switch {
	case code == "0":
		return signInSucceeded
	case entraFailures[code]:
		return signInFailed
	case entraAccepted[code]:
		return signInAccepted
	}
	return 0
}

// oktaOutcome maps an authentication event. Second-factor checks are left out: they say nothing about the
// password. The reference lists the values of credentialType, but not those of debugData.factor.
// INVALID_CREDENTIALS and LOCKED_OUT are the reasons Elastic's published Okta spray rule counts:
// https://www.elastic.co/guide/en/security/current/potential-okta-password-spray-single-source.html
// VERIFICATION_ERROR is counted for unknown logins; Okta's reference does not list outcome reasons.
func oktaOutcome(it *oktaLogEvent) signInOutcome {
	factor, _ := it.DebugContext.DebugData["factor"].(string)
	started := it.EventType == "user.session.start" && strings.EqualFold(it.Outcome.Result, "SUCCESS")
	if !started { // a session that began without a password still shows who works from an address
		factor = cmp.Or(factor, it.AuthenticationContext.CredentialType)
	}
	if factor != "" && !strings.Contains(strings.ToUpper(factor), "PASSWORD") {
		return 0
	}
	switch strings.ToUpper(it.Outcome.Result) {
	case "SUCCESS":
		switch {
		case started:
			return signInSucceeded
		case factor != "", it.EventType == "user.authentication.auth_via_AD_agent", it.EventType == "user.authentication.auth_via_LDAP_agent":
			return signInAccepted
		}
	case "FAILURE":
		switch strings.ToUpper(it.Outcome.Reason) {
		case "INVALID_CREDENTIALS", "LOCKED_OUT", "VERIFICATION_ERROR":
			return signInFailed
		}
	}
	return 0
}

// signInEvent is one user or service principal sign-in, held in memory during one collection.
type signInEvent struct {
	at          time.Time
	addr, group string // address and its /24 or /64; empty when the log has none
	asn         int64
	client      string // sanitized client identifier
	user        string // comparison key: user name, or application ID
	userID      string
	name        string // sanitized display form
	code        string
	outcome     signInOutcome

	// Of a service principal:
	owner   string // the tenant that the application is registered in
	keyID   string // the key it signed in with
	keyless bool   // it signed in without a key that somebody could copy
}

// addedKey is one secret, certificate, or API token added to an application or service principal.
type addedKey struct {
	at                               time.Time
	activity                         string
	actor, actorID, actorName        string
	actorIsApp                       bool
	addr, group                      string
	targetID, targetName, targetType string
	keyTypes, keyIDs                 []string
}

type signInData struct {
	since time.Time
	users []signInEvent
	apps  []signInEvent
	keys  []addedKey
}

// sprayCluster is a set of failures attributed to one source network, client identifier, or ASN.
type sprayCluster struct {
	scope, key string
	client     string // members share this client; empty for a whole source network
	shared     bool
	fails      []int // failures left after ordinary mistakes are removed
	attack     []int // failures inside the windows that meet a spray threshold
	pace       string
	medianGap  time.Duration
	peakHour   int
}

type sprayHit struct {
	event   int
	cluster *sprayCluster
}

type appHit struct {
	group, app string
	failures   []int
	success    int
	failedApps int // applications with secret failures from the same network
	sprayed    bool
}

type appSource struct {
	group     string
	apps      []string
	displaced int
	failed    int
	events    []int
}

type keyHit struct {
	events  []addedKey
	follows string // rule ID of the attack it follows
}

type signInFindings struct {
	users, apps []signInEvent
	sprays      []*sprayCluster
	hits        []sprayHit
	appHits     []appHit
	appSources  []appSource
	keys        []keyHit
}

type userSource struct{ user, group string }

// sourceHistory lists one user's failures and sign-ins from one network, oldest first.
type sourceHistory struct {
	fails, oks []time.Time
	clients    map[string]time.Time // first sign-in by client identifier
	regular    int8                 // cached result of established: 0 unknown, 1 yes, -1 no
}

// typo reports a failure followed by the same user's sign-in from the same network within typoRecovery.
func (h *sourceHistory) typo(at time.Time) bool {
	i := sort.Search(len(h.oks), func(i int) bool { return !h.oks[i].Before(at) })
	return i < len(h.oks) && h.oks[i].Sub(at) <= typoRecovery
}

// established reports a user who signs in from this network in the ordinary way: without a failure
// before it, or right after a typo.
func (h *sourceHistory) established() bool {
	if h.regular != 0 {
		return h.regular > 0
	}
	h.regular = -1
	for _, ok := range h.oks {
		n := sort.Search(len(h.fails), func(i int) bool { return h.fails[i].After(ok) })
		if n == 0 || ok.Sub(h.fails[n-1]) <= typoRecovery {
			h.regular = 1
			break
		}
	}
	return h.regular > 0
}

// retrying reports failures repeated for hours from one network, as a device with an old password does.
func (h *sourceHistory) retrying() bool {
	return len(h.fails) >= staleMinFailures && h.fails[len(h.fails)-1].Sub(h.fails[0]) >= staleMinSpan
}

// ownClient reports a client this user also signs in with from this network. During an identity provider
// or directory outage everybody fails with the client they normally use.
func (h *sourceHistory) ownClient(client string) bool {
	_, ok := h.clients[client]
	return ok && client != ""
}

// signedInBefore reports a sign-in from this network before at, with any client or with the given one.
func (h *sourceHistory) signedInBefore(at time.Time, client string) bool {
	if client != "" {
		first, ok := h.clients[client]
		return ok && first.Before(at)
	}
	return len(h.oks) > 0 && h.oks[0].Before(at)
}

type sprayDetector struct {
	set      core.IdPSignInSettings
	events   []signInEvent
	history  map[userSource]*sourceHistory
	byGroup  map[string][]int
	byClient map[string][]int
	byASN    map[string][]int
}

func detectSignInThreats(data signInData, set core.IdPSignInSettings) signInFindings {
	byTime := func(a, b signInEvent) int {
		if c := a.at.Compare(b.at); c != 0 {
			return c
		}
		return strings.Compare(a.user, b.user)
	}
	slices.SortStableFunc(data.users, byTime)
	slices.SortStableFunc(data.apps, byTime)
	slices.SortStableFunc(data.keys, func(a, b addedKey) int { return a.at.Compare(b.at) })

	d := &sprayDetector{
		set: set, events: data.users, history: make(map[userSource]*sourceHistory),
		byGroup: make(map[string][]int), byClient: make(map[string][]int), byASN: make(map[string][]int),
	}
	for i, e := range d.events {
		if e.group != "" {
			d.byGroup[e.group] = append(d.byGroup[e.group], i)
			h := d.history[userSource{e.user, e.group}]
			if h == nil {
				h = &sourceHistory{}
				d.history[userSource{e.user, e.group}] = h
			}
			if e.outcome == signInFailed {
				h.fails = append(h.fails, e.at)
			} else {
				h.oks = append(h.oks, e.at)
				if _, seen := h.clients[e.client]; !seen {
					if h.clients == nil {
						h.clients = make(map[string]time.Time)
					}
					h.clients[e.client] = e.at
				}
			}
		}
		if e.client != "" {
			d.byClient[e.client] = append(d.byClient[e.client], i)
		}
		if e.asn > 0 {
			key := fmt.Sprintf("AS%d", e.asn)
			d.byASN[key] = append(d.byASN[key], i)
		}
	}
	out := signInFindings{users: data.users, apps: data.apps}
	out.sprays, out.hits = d.sprays()
	out.appHits, out.appSources = detectAppSignIns(data, set, out.sprays)
	out.keys = linkAddedKeys(data, out)
	return out
}

func (d *sprayDetector) sprays() ([]*sprayCluster, []sprayHit) {
	var sprays []*sprayCluster
	hits := make(map[string]sprayHit)
	covered := make(map[int]bool)
	record := func(c *sprayCluster, members []int) {
		if len(c.attack) > 0 {
			sprays = append(sprays, c)
		}
		d.successes(c, members, hits)
	}

	for _, group := range sortedKeys(d.byGroup) {
		members := d.byGroup[group]
		failing := d.users(d.failures(members))
		if failing < min(d.set.SprayMinUsers, d.set.SuccessMinUsers) {
			continue
		}
		established, recovered := make(map[string]bool), make(map[string]bool)
		for _, i := range members {
			h, u := d.at(i), d.events[i].user
			if h.established() {
				established[u] = true
			}
			if len(h.fails) > 0 && len(h.oks) > 0 {
				recovered[u] = true
			}
		}
		c := &sprayCluster{scope: sprayScopeSource, key: group,
			shared: (len(established) >= sharedMinUsers && len(established)*sharedFailuresPerOK >= failing) ||
				(len(recovered) >= sharedMinUsers && len(recovered)*outageFailuresPerOK >= failing)}
		if !c.shared {
			c.fails = d.failures(members)
			d.measure(c, true)
			record(c, members)
			// Every failure from a spray source belongs to it, not to a client or ASN cluster.
			if len(c.attack) > 0 {
				for _, i := range c.fails {
					covered[i] = true
				}
			}
			continue
		}
		// Shared address: only failures that ordinary mistakes do not explain, and either a burst no group
		// of people produces, or one client that almost only fails.
		for _, i := range d.failures(members) {
			h := d.at(i)
			if h.typo(d.events[i].at) || (h.retrying() && h.established()) || h.ownClient(d.events[i].client) {
				continue
			}
			c.fails = append(c.fails, i)
		}
		d.measure(c, false)
		byClient, all := d.splitByClient(c.fails), d.splitByClient(members)
		for _, client := range sortedKeys(byClient) {
			clientMembers := all[client]
			if client == "" || !d.mostlyFails(byClient[client], clientMembers) {
				continue
			}
			sub := &sprayCluster{scope: sprayScopeSource, key: group, client: client, shared: true, fails: byClient[client]}
			d.measure(sub, true)
			if len(sub.attack) > 0 && len(c.attack) == 0 {
				c = sub
			}
			d.successes(sub, clientMembers, hits)
		}
		if len(c.attack) > 0 {
			sprays = append(sprays, c)
			for _, i := range c.attack {
				covered[i] = true
			}
		}
	}

	spread := func(scope string, index map[string][]int) {
		for _, key := range sortedKeys(index) {
			members := index[key]
			c := &sprayCluster{scope: scope, key: key}
			if scope == sprayScopeClient {
				c.client = key
			}
			groups := make(map[string]bool)
			for _, i := range d.failures(members) {
				if covered[i] {
					continue
				}
				if h := d.at(i); h != nil && (h.typo(d.events[i].at) || h.established() || h.retrying()) {
					continue
				}
				c.fails = append(c.fails, i)
				groups[d.events[i].group] = true
			}
			users := d.users(c.fails)
			if users < d.set.SprayMinUsers || len(groups) < 2 || !d.mostlyFails(c.fails, members) {
				continue
			}
			if scope == sprayScopeClient {
				d.measure(c, true)
			}
			first, last := d.span(c.fails)
			if len(c.attack) == 0 && users >= d.set.DistributedMinUsers && len(groups) >= d.set.DistributedMinSources &&
				len(c.fails) <= distributedMaxTries*users && last.Sub(first) >= distributedMinSpan {
				c.attack, c.pace = c.fails, sprayPaceSlow
			}
			if scope == sprayScopeClient {
				record(c, members)
			} else if len(c.attack) > 0 {
				// An ASN alone does not tie a later sign-in to the attack.
				sprays = append(sprays, c)
			}
			for _, i := range c.attack {
				covered[i] = true
			}
		}
	}
	spread(sprayScopeClient, d.byClient)
	spread(sprayScopeNetwork, d.byASN)

	sort.SliceStable(sprays, func(i, j int) bool { return len(sprays[i].attack) > len(sprays[j].attack) })
	out := make([]sprayHit, 0, len(hits))
	for _, u := range sortedKeys(hits) {
		out = append(out, hits[u])
	}
	return sprays, out
}

// successes attributes later sign-ins of the cluster's source or client to the spray, once the failures
// reach the success_* thresholds. A user who signed in from that network before the first failure is not
// attributed; on a shared address the earlier sign-in must have used the same client.
func (d *sprayDetector) successes(c *sprayCluster, members []int, hits map[string]sprayHit) {
	if len(c.fails) < d.set.SuccessMinFailures || d.users(c.fails) < d.set.SuccessMinUsers {
		return
	}
	first, _ := d.span(c.fails)
	// A client seen signing in before the attack belongs to other people too. Then only sign-ins from a
	// network that also produced failures count.
	clientNew := first.Sub(d.events[0].at) >= clientNewAfter
	groups := make(map[string]bool)
	if c.scope == sprayScopeClient {
		for _, i := range members {
			if d.events[i].outcome != signInFailed && d.events[i].at.Before(first) {
				clientNew = false
				break
			}
		}
		for _, i := range c.fails {
			groups[d.events[i].group] = true
		}
	}
	earlier := ""
	if c.shared {
		earlier = c.client
	}
	for _, i := range members {
		e := d.events[i]
		if e.outcome == signInFailed || !e.at.After(first) {
			continue
		}
		if c.scope == sprayScopeClient && !clientNew && !groups[e.group] {
			continue
		}
		if h := d.at(i); h != nil && h.signedInBefore(first, earlier) {
			continue
		}
		if prev, ok := hits[e.user]; !ok || d.events[prev.event].outcome < e.outcome {
			hits[e.user] = sprayHit{event: i, cluster: c}
		}
	}
}

// measure marks the failures inside windows that meet a pace threshold. hourly also accepts the
// attempts-per-hour threshold.
func (d *sprayDetector) measure(c *sprayCluster, hourly bool) {
	marked := make(map[int]bool)
	pause := max(burstPause, burstPauseGapFactor*d.set.SprayMaxMedianGap)
	for start := 0; start < len(c.fails); {
		end := start + 1
		for end < len(c.fails) && d.gap(c.fails, end) <= pause {
			end++
		}
		burst := c.fails[start:end]
		if len(burst) >= d.set.SprayMinUsers && d.users(burst) >= d.set.SprayMinUsers {
			if m := d.median(burst); m <= d.set.SprayMaxMedianGap {
				if c.pace == "" || m < c.medianGap {
					c.medianGap = m
				}
				c.pace = sprayPaceBurst
				for _, i := range burst {
					marked[i] = true
				}
			}
		}
		start = end
	}

	inWindow := make(map[string]int)
	left, markedTo := 0, 0
	for right, i := range c.fails {
		inWindow[d.events[i].user]++
		for d.events[i].at.Sub(d.events[c.fails[left]].at) >= time.Hour {
			u := d.events[c.fails[left]].user
			if inWindow[u]--; inWindow[u] == 0 {
				delete(inWindow, u)
			}
			left++
		}
		n := right - left + 1
		c.peakHour = max(c.peakHour, n)
		if !hourly || n < d.set.SprayMinAttemptsPerHour || len(inWindow) < d.set.SprayMinUsers {
			continue
		}
		if c.pace == "" {
			c.pace = sprayPaceHourly
		}
		for k := max(left, markedTo); k <= right; k++ {
			marked[c.fails[k]] = true
		}
		markedTo = right + 1
	}
	for _, i := range c.fails {
		if marked[i] {
			c.attack = append(c.attack, i)
		}
	}
	if c.pace == sprayPaceHourly {
		c.medianGap = d.median(c.attack)
	}
}

func (d *sprayDetector) at(i int) *sourceHistory {
	return d.history[userSource{d.events[i].user, d.events[i].group}]
}

func (d *sprayDetector) failures(idx []int) []int {
	var out []int
	for _, i := range idx {
		if d.events[i].outcome == signInFailed {
			out = append(out, i)
		}
	}
	return out
}

func (d *sprayDetector) splitByClient(idx []int) map[string][]int {
	out := make(map[string][]int)
	for _, i := range idx {
		out[d.events[i].client] = append(out[d.events[i].client], i)
	}
	return out
}

func (d *sprayDetector) users(idx []int) int {
	seen := make(map[string]bool)
	for _, i := range idx {
		seen[d.events[i].user] = true
	}
	return len(seen)
}

// mostlyFails compares users with failures against users who sign in among members.
func (d *sprayDetector) mostlyFails(fails, members []int) bool {
	ok := make(map[string]bool)
	for _, i := range members {
		if d.events[i].outcome == signInSucceeded {
			ok[d.events[i].user] = true
		}
	}
	return d.users(fails) >= sharedFailuresPerOK*len(ok)
}

func (d *sprayDetector) gap(idx []int, i int) time.Duration {
	return d.events[idx[i]].at.Sub(d.events[idx[i-1]].at)
}

func (d *sprayDetector) median(idx []int) time.Duration {
	if len(idx) < 2 {
		return 0
	}
	gaps := make([]time.Duration, 0, len(idx)-1)
	for i := 1; i < len(idx); i++ {
		gaps = append(gaps, d.gap(idx, i))
	}
	slices.Sort(gaps)
	return gaps[len(gaps)/2]
}

func (d *sprayDetector) span(idx []int) (first, last time.Time) {
	if len(idx) == 0 {
		return first, last
	}
	return d.events[idx[0]].at, d.events[idx[len(idx)-1]].at
}

// ============================================================================
// Service principals
// ============================================================================

func detectAppSignIns(data signInData, set core.IdPSignInSettings, sprays []*sprayCluster) ([]appHit, []appSource) {
	type pair struct{ app, group string }
	oks, fails := make(map[pair][]int), make(map[pair][]int)
	appGroups, groupApps := make(map[string]map[string]bool), make(map[string]map[string]bool)
	put := func(m map[string]map[string]bool, k, v string) {
		if m[k] == nil {
			m[k] = make(map[string]bool)
		}
		m[k][v] = true
	}
	for i, e := range data.apps {
		if e.group == "" {
			continue
		}
		p := pair{e.user, e.group}
		put(groupApps, e.group, e.user)
		if e.outcome == signInFailed {
			fails[p] = append(fails[p], i)
		} else {
			oks[p] = append(oks[p], i)
			put(appGroups, e.user, e.group)
		}
	}
	sprayed := make(map[string]bool)
	for _, c := range sprays {
		if c.scope == sprayScopeSource && !c.shared {
			sprayed[c.key] = true
		}
	}
	// Rotating or setting up a secret also produces failures before the first sign-in. The audit log shows
	// it: somebody at another network added a credential to that application before the sign-in.
	keyAdded := func(e signInEvent) bool {
		for _, k := range data.keys {
			if k.at.Before(e.at.Add(signInClockSkew)) && k.group != e.group && k.actor != e.user &&
				((e.userID != "" && k.targetID == e.userID) || k.targetID == e.user ||
					(k.targetName != "" && strings.EqualFold(k.targetName, e.name))) {
				return true
			}
		}
		return false
	}
	// History starts at the oldest event read, which is later than data.since after a truncated read.
	begin := data.since
	if len(data.apps) > 0 && data.apps[0].at.After(begin) {
		begin = data.apps[0].at
	}

	// newHere reports a service principal that signed in from one or two other networks before start, at
	// least one of them regularly. Hosted CI runners change address on every run and never qualify.
	newHere := func(app, group string, start time.Time) bool {
		if start.Sub(begin) < set.Lookback/spHistoryPartOfRange {
			return false
		}
		homes, networks := 0, 0
		for home := range appGroups[app] {
			h := oks[pair{app, home}]
			n := sort.Search(len(h), func(i int) bool { return !data.apps[h[i]].at.Before(start) })
			if home == group || n == 0 {
				continue
			}
			if networks++; networks > spMaxNetworks {
				return false
			}
			if n >= spHomeMinSignIns && data.apps[h[n-1]].at.Sub(data.apps[h[0]].at) >= spHomeMinSpan {
				homes++
			}
		}
		return homes > 0
	}

	var hits []appHit
	var sources []appSource
	for _, group := range sortedKeys(groupApps) {
		src := appSource{group: group, apps: sortedKeys(groupApps[group])}
		var found []appHit
		residents := 0
		for _, app := range src.apps {
			fail, ok := fails[pair{app, group}], oks[pair{app, group}]
			src.events = append(append(src.events, fail...), ok...)
			if len(ok) >= spHomeMinSignIns && data.apps[ok[len(ok)-1]].at.Sub(data.apps[ok[0]].at) >= spHomeMinSpan {
				residents++
			}
			if len(ok) > 0 && newHere(app, group, data.apps[ok[0]].at) {
				src.displaced++
			}
			// Automation whose secret expired signed in from this address before the first failure.
			if len(fail) == 0 || (len(ok) > 0 && data.apps[ok[0]].at.Before(data.apps[fail[0]].at)) {
				continue
			}
			src.failed++
			if len(ok) > 0 {
				found = append(found, appHit{group: group, app: app, failures: fail, success: ok[0], sprayed: sprayed[group]})
			}
		}
		for _, h := range found {
			h.failedApps = src.failed
			if src.failed == 1 && !h.sprayed && keyAdded(data.apps[h.success]) {
				continue
			}
			hits = append(hits, h)
		}
		// Three service principals behind one address is also one automation account per environment, and one
		// of those can hold an expired secret. A second sign is required: service principals that run
		// elsewhere, or secret failures of several service principals at an address where none runs regularly.
		if len(src.apps) >= set.ServicePrincipalsPerSource &&
			(src.displaced >= set.ServicePrincipalsPerSource || (src.displaced > 0 && src.failed > 0) || (src.failed > 1 && residents == 0)) {
			slices.Sort(src.events)
			sources = append(sources, src)
		}
	}
	return hits, sources
}

// ============================================================================
// Credentials added to applications
// ============================================================================

func linkAddedKeys(data signInData, found signInFindings) []keyHit {
	type mark struct {
		at   time.Time
		rule string
	}
	actors, networks := make(map[string]mark), make(map[string]mark)
	set := func(m map[string]mark, key string, at time.Time, rule string) {
		if prev, ok := m[key]; key != "" && (!ok || at.Before(prev.at)) {
			m[key] = mark{at, rule}
		}
	}
	for _, h := range found.hits {
		e := data.users[h.event]
		set(actors, e.user, e.at, RuleIdPSignInAfterSpray)
		set(actors, e.userID, e.at, RuleIdPSignInAfterSpray)
		if !h.cluster.shared {
			set(networks, e.group, e.at, RuleIdPSignInAfterSpray)
		}
	}
	for _, c := range found.sprays {
		if c.scope == sprayScopeSource && !c.shared {
			set(networks, c.key, data.users[c.attack[0]].at, RuleIdPPasswordSpray)
		}
	}
	for _, h := range found.appHits {
		e := data.apps[h.success]
		set(actors, e.user, e.at, RuleIdPSPSignInAfterFailures)
		set(actors, e.userID, e.at, RuleIdPSPSignInAfterFailures)
		set(networks, h.group, e.at, RuleIdPSPSignInAfterFailures)
	}
	for _, s := range found.appSources {
		set(networks, s.group, data.apps[s.events[0]].at, RuleIdPSPsOneSource)
	}

	byTarget := make(map[string]*keyHit)
	for _, k := range data.keys {
		key := k.targetID + "\x00" + firstNonEmpty(k.actor, k.addr)
		h := byTarget[key]
		if h == nil {
			h = &keyHit{}
			byTarget[key] = h
		}
		h.events = append(h.events, k)
		for _, m := range []mark{actors[k.actor], actors[k.actorID], networks[k.group]} {
			// The two logs are written by different services; allow for skew between them.
			if h.follows == "" && m.rule != "" && !k.at.Before(m.at.Add(-signInClockSkew)) {
				h.follows = m.rule
			}
		}
	}
	var out []keyHit
	for _, key := range sortedKeys(byTarget) {
		out = append(out, *byTarget[key])
	}
	return out
}

// ============================================================================
// Facts
// ============================================================================

// facts returns one fact per detection. User names appear only for users who signed in, or whose password
// was accepted, after a spray, and for the actor of an added credential.
func (f signInFindings) facts(collector, targetID string, common map[string]any) []core.Fact {
	var out []core.Fact
	totals := make(map[string]int)
	add := func(kind, key string, first, last time.Time, data map[string]any) {
		if totals[kind]++; totals[kind] > maxSignInFactsPerKind {
			return
		}
		for k, v := range common {
			data[k] = v
		}
		data["first_seen_at"], data["last_seen_at"] = first.Format(time.RFC3339), last.Format(time.RFC3339)
		out = append(out, core.NewFact(collector, targetID, kind, key, data))
	}

	for _, c := range f.sprays {
		data := f.clusterData(c, c.attack)
		data["pace"], data["peak_attempts_per_hour"] = c.pace, c.peakHour
		if c.pace != sprayPaceSlow {
			data["median_gap_seconds"] = c.medianGap.Seconds()
		}
		key := c.key
		if c.scope == sprayScopeClient {
			key = shortHash(c.key)
		}
		add(FactKindSignInSpray, c.scope+":"+key, f.users[c.attack[0]].at, f.users[c.attack[len(c.attack)-1]].at, data)
	}

	// Accounts of one attack share its counts.
	counts := make(map[*sprayCluster]map[string]any)
	for _, h := range f.hits {
		e := f.users[h.event]
		if counts[h.cluster] == nil {
			counts[h.cluster] = f.clusterData(h.cluster, h.cluster.fails)
		}
		data := maps.Clone(counts[h.cluster])
		outcome := signInOutcomeSignedIn
		if e.outcome == signInAccepted {
			outcome = signInOutcomeAccepted
		}
		data["outcome"], data["result_code"] = outcome, e.code
		// Not "account" or "username": containment reads those keys as accounts of a host.
		data["affected_user"], data["affected_user_id"] = e.name, safeID(e.userID)
		data["signed_in_at"] = e.at.Format(time.RFC3339)
		data["sign_in_address"], data["sign_in_client"] = orUnknown(e.addr), orUnknown(e.client)
		add(FactKindSignInAfterSpray, outcome+":"+shortHash(e.user), f.users[h.cluster.fails[0]].at, e.at, data)
	}

	for _, h := range f.appHits {
		e := f.apps[h.success]
		add(FactKindSPSignInAfterFail, h.group+":"+shortHash(h.app), f.apps[h.failures[0]].at, e.at, map[string]any{
			"service_principal": e.name, "app_id": safeID(e.user), "service_principal_id": safeID(e.userID),
			"source_address": e.addr, "source_network": h.group,
			"failures": len(h.failures), "error_codes": codeCounts(f.apps, h.failures),
			"signed_in_at": e.at.Format(time.RFC3339), "failing_service_principals": h.failedApps, "source_sprayed_users": h.sprayed,
		})
	}

	for _, s := range f.appSources {
		var names, ids []string
		var failures []int
		for _, i := range s.events {
			names = mergeUniqueStrings(names, []string{f.apps[i].name})
			ids = mergeUniqueStrings(ids, []string{safeID(f.apps[i].user)})
			if f.apps[i].outcome == signInFailed {
				failures = append(failures, i)
			}
		}
		addresses := addressList(f.apps, s.events)
		add(FactKindSPSharedSource, s.group, f.apps[s.events[0]].at, f.apps[s.events[len(s.events)-1]].at, map[string]any{
			"source_address": addresses[0], "source_addresses": capped(addresses), "source_network": s.group,
			"service_principal_count": len(s.apps), "service_principals": capped(names), "app_ids": capped(ids),
			"running_elsewhere": s.displaced, "failures": len(failures), "error_codes": codeCounts(f.apps, failures),
		})
	}

	for _, h := range f.keys {
		last := h.events[len(h.events)-1]
		var types, ids, addresses []string
		for _, k := range h.events {
			types = mergeUniqueStrings(types, k.keyTypes)
			ids = mergeUniqueStrings(ids, k.keyIDs)
			addresses = mergeUniqueStrings(addresses, []string{k.addr})
		}
		if len(types) == 0 {
			types = []string{unknownValue}
		}
		actorKind := "user"
		if last.actorIsApp {
			actorKind = "application"
		}
		add(FactKindAppCredentialAdded, shortHash(last.targetID+"\x00"+last.actor), h.events[0].at, last.at, map[string]any{
			"application": orUnknown(last.targetName), "object_id": safeID(last.targetID), "object_type": orUnknown(last.targetType),
			"actor": orUnknown(last.actorName), "actor_kind": actorKind, "activity": last.activity,
			"added": len(h.events), "key_types": types, "key_ids": capped(ids),
			"source_addresses": capped(addresses), "follows_rule": h.follows,
		})
	}
	for i := range out {
		if n := totals[out[i].Kind]; n > maxSignInFactsPerKind {
			out[i].Data["detections_total"] = n
			out[i].ContentHash = core.ComputeContentHash(out[i].Kind, out[i].Key, out[i].Data)
		}
	}
	return out
}

func (f signInFindings) clusterData(c *sprayCluster, idx []int) map[string]any {
	users, clients := make(map[string]bool), make(map[string]int)
	asn := int64(0)
	for _, i := range idx {
		e := f.users[i]
		users[e.user] = true
		if e.client != "" {
			clients[e.client]++
		}
		if asn == 0 {
			asn = e.asn
		}
	}
	addresses := addressList(f.users, idx)
	data := map[string]any{
		"scope": c.scope, "shared_address": c.shared,
		"attempts": len(idx), "distinct_users": len(users),
		"source_addresses": capped(addresses), "source_count": len(addresses),
		"client_identifiers": capped(topKeys(clients)), "client_count": len(clients),
		"error_codes": codeCounts(f.users, idx),
	}
	if c.scope == sprayScopeSource {
		data["source_network"] = c.key
	}
	if len(addresses) == 1 {
		data["source_address"] = addresses[0]
	}
	if asn > 0 && c.scope != sprayScopeClient {
		data["asn"] = asn
	}
	return data
}

func addressList(events []signInEvent, idx []int) []string {
	counts := make(map[string]int)
	for _, i := range idx {
		if a := events[i].addr; a != "" {
			counts[a]++
		}
	}
	return topKeys(counts)
}

func codeCounts(events []signInEvent, idx []int) []string {
	counts := make(map[string]int)
	for _, i := range idx {
		counts[events[i].code]++
	}
	out := []string{}
	for _, code := range capped(topKeys(counts)) {
		out = append(out, fmt.Sprintf("%s x%d", orUnknown(code), counts[code]))
	}
	return out
}

// topKeys sorts by count, then by name.
func topKeys(counts map[string]int) []string {
	keys := sortedKeys(counts)
	sort.SliceStable(keys, func(i, j int) bool { return counts[keys[i]] > counts[keys[j]] })
	return keys
}

func capped(list []string) []string {
	if len(list) > maxListedItems {
		list = list[:maxListedItems]
	}
	return append([]string{}, list...)
}

func shortHash(s string) string {
	return core.ComputeFingerprint("idp.sign_in", s, "")[:16]
}

func orUnknown(s string) string {
	if s == "" {
		return unknownValue
	}
	return s
}

// safeID returns an identifier that can be placed in a command, or "".
func safeID(s string) string {
	if apiErrorCodePattern.MatchString(s) {
		return s
	}
	return ""
}

// IsSignInFactKind reports whether kind is a sign-in log detection.
func IsSignInFactKind(kind string) bool {
	return strings.HasPrefix(kind, signInFactKindPrefix)
}
