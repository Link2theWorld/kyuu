package anomaly

import (
	"container/list"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	// sshRunMinFailures is the number of failures that makes an accepted login suspicious. The OpenSSH client
	// asks for a password three times per invocation, so ten failures take a person four invocations; three
	// invocations that all fail stay below it. It equals the count at which ssh_auth_bruteforce is CRITICAL.
	// The public reports describe runs of 100 and more.
	sshRunMinFailures = 10
	// sshMultiAccountMin is the number of distinct accounts that makes a source a sprayer. A person who does
	// not know the login name of a cloud image tries about five (own name, root, admin, ubuntu, ec2-user).
	// The public reports describe 20 and more.
	sshMultiAccountMin = 6
	// sshKeyOffersPerConn is the sshd default for MaxAuthTries. ssh-agent offers its keys one by one, and each
	// refusal is logged as a failure, so refusals up to this number on one connection count as one attempt.
	sshKeyOffersPerConn = 6
	// sshEventRepeatInterval is how long an unchanged finding for one source stays quiet. The wake controller
	// drops events during its cooldown (five minutes by default), so an attack that goes on has to be reported
	// again soon after the cooldown ends. One minute bounds that delay.
	sshEventRepeatInterval = time.Minute

	// sshFastGuesses is how short maxSSHGuessesPerSource guesses take only for a tool that guesses. sshd answers a wrong
	// password after about two seconds, so a program with an old one, and a person even more, needs longer.
	sshFastGuesses = 90 * time.Second

	maxSSHGuessesPerSource  = 64
	maxSSHAccountsPerSource = 64
	maxSSHLoginsPerSource   = 16
	maxSSHAccountNameRunes  = 64
)

// Metadata keys of accepted-login events.
const (
	metaSSHAccount = "ssh_account"
	metaSSHMethod  = "ssh_auth_method"
)

// MetaLogHost is the metadata key of the computer that an sshd line names as its writer, or of the site that an access log
// is about when the request named another one.
const MetaLogHost = "log_host"

// sshAccountDigest is a salted SHA-256 prefix of a user name. People type passwords into the user name prompt,
// so names of failed attempts are never kept.
type sshAccountDigest [8]byte

type sshProbeEntry struct {
	ts      time.Time
	kind    string // invalid_user | failed_auth | preauth_close | banner_err
	account sshAccountDigest
	port    int
	count   int
	key     bool // the failure was a refused key, not a wrong password
}

// sshTried is what the failures on one account tell of those who tried.
type sshTried struct {
	last     time.Time
	unknown  bool // the server has no such account
	root     bool
	common   bool // everybody guesses the name
	password bool // one was wrong; otherwise only keys were refused, or nothing was sent
}

// sshCommonNames are accounts that everybody guesses: they come with a system or a program, or are what people think of first.
var sshCommonNames = func() map[string]bool {
	names := make(map[string]bool)
	for _, name := range strings.Fields(`root admin administrator sysadmin superuser user guest test tester testuser demo temp operator support service
		ubuntu debian centos fedora ec2-user cloud-user opc azureuser vagrant pi odroid orangepi raspberry kali
		git gitlab github gitlab-runner jenkins ansible docker deploy deployer dev developer devops node nodejs web webadmin webmaster www www-data
		nginx apache apache2 httpd tomcat wordpress ftp ftpuser ftpadmin sftp mail postfix postmaster oracle postgres postgresql mysql mariadb mongo
		mongodb redis elastic elasticsearch hadoop spark hive kafka zookeeper nagios zabbix grafana prometheus minecraft steam teamspeak ts
		server client student usuario ubnt plex jupyter daemon bin sys sync games man lp news uucp proxy list irc nobody halt shutdown adm sshd`) {
		names[name] = true
	}
	return names
}()

func (t *sshTried) add(rec sshAuthRecord) {
	name := strings.ToLower(rec.user)
	t.last = rec.ts
	t.unknown = t.unknown || rec.unknown
	t.root = name == "root"
	t.common = sshCommonNames[name] || sshCommonNames[strings.TrimRight(name, "0123456789")]
	t.password = t.password || rec.kind == sshKindFailedAuth && !sshKeyMethod(rec.method)
}

// sshGuess is one failed attempt that could have succeeded by guessing. It is kept apart from the general event
// list so that a flood of other lines cannot push the run out before the login that ends it.
type sshGuess struct {
	ts      time.Time
	account sshAccountDigest
	port    int
	pending bool // from "Invalid user"; the password failure on the same connection replaces it
}

// sshLogin is an account that signed in from a source. The name is kept because the event has to state it.
type sshLogin struct {
	ip       string // of the last sign-in
	name     string
	method   string
	span     timeSpan
	reported bool // ssh_auth_success_after_failures was raised for this account
}

type sshSourceWindow struct {
	client   string
	events   []sshProbeEntry
	guesses  []sshGuess
	accounts map[sshAccountDigest]sshTried // accounts with unsettled failures
	unknown  []time.Time                   // the last connections of a day for accounts that the server does not have
	logins   map[sshAccountDigest]*sshLogin

	runReportedAt time.Time // last ssh_auth_success_after_failures from this source
	webReportedAt time.Time // last ssh_login_after_web_probe from this source
	webReported   webHistoryLevel

	emittedAt  time.Time
	emittedSev int
	emitted    map[string]bool

	lruElem *list.Element
}

func newSSHAccountSalt() [16]byte {
	var salt [16]byte
	_, _ = rand.Read(salt[:]) // crypto/rand.Read does not return an error since Go 1.24
	return salt
}

func (w *LogTailWatcher) sshAccount(name string) sshAccountDigest {
	h := sha256.New()
	_, _ = h.Write(w.sshSalt[:])
	_, _ = h.Write([]byte(name))
	var d sshAccountDigest
	copy(d[:], h.Sum(nil))
	return d
}

// signedInWithKeyLocked reports whether the client got into the server with a key that it accepts, as its administrators do.
func (w *LogTailWatcher) signedInWithKeyLocked(source string) bool {
	win := w.sshSources[core.ClientKey(source)]
	if win == nil {
		return false
	}
	for _, login := range win.logins {
		if sshKeyMethod(login.method) {
			return true
		}
	}
	return false
}

func (win *sshSourceWindow) prune(now time.Time) {
	cutoff := now.Add(-defaultSSHWindow)
	win.events = dropWhile(win.events, func(e sshProbeEntry) bool { return e.ts.Before(cutoff) })
	win.guesses = dropWhile(win.guesses, func(g sshGuess) bool { return g.ts.Before(cutoff) })
	win.unknown = dropWhile(win.unknown, func(ts time.Time) bool { return ts.Before(now.Add(-24 * time.Hour)) })
	for acct, tried := range win.accounts {
		if tried.last.Before(cutoff) {
			delete(win.accounts, acct)
		}
	}
	for acct, login := range win.logins {
		if login.span.last.Before(cutoff) {
			delete(win.logins, acct)
		}
	}
	if win.runReportedAt.Before(cutoff) {
		win.runReportedAt = time.Time{}
	}
	if win.webReportedAt.Before(cutoff) {
		win.webReportedAt, win.webReported = time.Time{}, webHistoryNone
	}
}

// recordFailure adds one parsed failure line to the window.
func (win *sshSourceWindow) recordFailure(rec sshAuthRecord, acct sshAccountDigest) {
	key := rec.kind == sshKindFailedAuth && sshKeyMethod(rec.method)
	win.events = keepLast(append(win.events, sshProbeEntry{
		ts: rec.ts, kind: rec.kind, account: acct, port: rec.port, count: rec.count, key: key,
	}), defaultSSHMaxEventsIP)

	if rec.kind == sshKindBannerErr && rec.user == "" {
		return
	}
	if win.accounts == nil {
		win.accounts = make(map[sshAccountDigest]sshTried)
	}
	tried, known := win.accounts[acct]
	if !known && len(win.accounts) >= maxSSHAccountsPerSource {
		evictOldest(win.accounts, func(t sshTried) time.Time { return t.last })
	}
	tried.add(rec)
	win.accounts[acct] = tried

	switch {
	case rec.kind == sshKindInvalidUser:
		win.unknown = keepLast(append(win.unknown, rec.ts), sshRunMinFailures)
		win.guesses = append(win.guesses, sshGuess{ts: rec.ts, account: acct, port: rec.port, pending: true})
	case rec.kind == sshKindFailedAuth && !key:
		n := rec.count
		for i := len(win.guesses) - 1; i >= 0; i-- {
			if g := &win.guesses[i]; g.pending && g.port == rec.port && g.account == acct {
				g.pending = false
				n--
				break
			}
		}
		for ; n > 0; n-- {
			win.guesses = append(win.guesses, sshGuess{ts: rec.ts, account: acct, port: rec.port})
		}
	}
	win.guesses = keepLast(win.guesses, maxSSHGuessesPerSource)
}

// onlyKeys reports that the server refused nothing but keys of accounts that it has, as it does for a program of the owner whose
// key was taken off it and which tries again all day. Nobody guesses keys. Those for root are what stolen ones are tried on.
func (win *sshSourceWindow) onlyKeys() bool {
	for _, tried := range win.accounts {
		if tried.unknown || tried.root || tried.password {
			return false
		}
	}
	return len(win.accounts) > 0 && len(win.accounts) < sshMultiAccountMin
}

// knownAccount reports that all failures were on one account that the server has and that nobody thinks of first. That can be
// its owner, or a program with an old password.
func (win *sshSourceWindow) knownAccount() bool {
	if n := len(win.guesses); n >= maxSSHGuessesPerSource && win.guesses[n-1].ts.Sub(win.guesses[0].ts) < sshFastGuesses {
		return false
	}
	for _, tried := range win.accounts {
		return len(win.accounts) == 1 && !tried.unknown && !tried.common
	}
	return false
}

// attempts returns the events with what sshd logs about one connection counted once: the line about a name that the server
// does not have, the refusal that follows it, the refused keys, and the disconnect at the end. Every wrong password counts,
// and so do refusals beyond sshKeyOffersPerConn, so a long list of keys on one connection still does.
func (win *sshSourceWindow) attempts() []sshProbeEntry {
	type conn struct {
		port    int
		account sshAccountDigest
	}
	offers := make(map[conn]int)
	unnamed := make(map[conn]bool) // the server does not have the account, and no refusal followed yet
	logged := make(map[conn]bool)
	out := make([]sshProbeEntry, 0, len(win.events))
	for _, e := range win.events {
		c := conn{e.port, e.account}
		seen := offers[c]
		if e.kind == sshKindPreauthClose && logged[c] {
			continue
		}
		logged[c] = true
		if e.key {
			offers[c] = seen + e.count
			over := maxInt(0, seen+e.count-sshKeyOffersPerConn) - maxInt(0, seen-sshKeyOffersPerConn)
			switch {
			case seen == 0:
				e.count = 1 + over
			case over > 0:
				e.count = over
			default:
				continue
			}
		}
		switch {
		case e.kind == sshKindInvalidUser:
			unnamed[c] = true
		case e.kind == sshKindFailedAuth && unnamed[c]:
			delete(unnamed, c)
			if e.count--; e.count == 0 {
				continue
			}
		}
		out = append(out, e)
	}
	return out
}

// openKeyOffer reports a refused key on the only connection seen from the source so far. sshd logs the same lines
// for ssh-agent working through its keys and for a probe; the next line decides: an accepted key, or a disconnect
// without a login. Until then the refusal is not an SSH probe, because an administrator who connects to a server
// with a web problem would otherwise complete a cross-port chain on every sign-in. A second connection, any other
// failure, or more than sshKeyOffersPerConn refusals end the wait.
func openKeyOffer(rec sshAuthRecord, attempts []sshProbeEntry) bool {
	return rec.kind == sshKindFailedAuth && len(attempts) == 1 && attempts[0].key && attempts[0].count == 1
}

// settle drops the failures of one account after that account signed in: they were typing errors or keys that
// ssh-agent offered first. Failures against other accounts stay, so signing in to an account of one's own does
// not reset a run against somebody else's.
func (win *sshSourceWindow) settle(acct sshAccountDigest) {
	events := win.events[:0]
	for _, e := range win.events {
		if e.account != acct {
			events = append(events, e)
		}
	}
	win.events = events
	guesses := win.guesses[:0]
	for _, g := range win.guesses {
		if g.account != acct {
			guesses = append(guesses, g)
		}
	}
	win.guesses = guesses
	delete(win.accounts, acct)
}

// sshFailureRun is the unsettled failure history of a source at the moment an account signs in.
type sshFailureRun struct {
	total       int // guesses, plus one for each other account seen only in key offers or dropped connections
	sameAccount int // guesses against the account that signed in
	accounts    int // distinct other accounts
	first       time.Time
}

func (win *sshSourceWindow) failureRun(acct sshAccountDigest) sshFailureRun {
	var run sshFailureRun
	guessed := make(map[sshAccountDigest]bool)
	for _, g := range win.guesses {
		run.total++
		guessed[g.account] = true
		if g.account == acct {
			run.sameAccount++
		}
		if run.first.IsZero() || g.ts.Before(run.first) {
			run.first = g.ts
		}
	}
	for other, tried := range win.accounts {
		if other == acct {
			continue // keys refused for the account that then signed in
		}
		run.accounts++
		if !guessed[other] {
			run.total++
			if run.first.IsZero() || tried.last.Before(run.first) {
				run.first = tried.last
			}
		}
	}
	return run
}

// changed reports whether a finding with these signals and severity is new for the source, and records it.
// Without this, every further line of a running attack would raise an event, and the wake controller would write
// one suppression record per line to the ledger.
func (win *sshSourceWindow) changed(ts time.Time, sev core.RiskLevel, signals []string) bool {
	expired := win.emittedAt.IsZero() || ts.Sub(win.emittedAt) >= sshEventRepeatInterval
	isNew := expired || sev.Weight() > win.emittedSev
	if expired {
		win.emitted = make(map[string]bool, len(signals))
		win.emittedSev = 0
	}
	for _, s := range signals {
		if !win.emitted[s] {
			win.emitted[s] = true
			isNew = true
		}
	}
	if isNew {
		win.emittedAt = ts
		win.emittedSev = maxInt(win.emittedSev, sev.Weight())
	}
	return isNew
}

// How an accepted login relates to the failures before it.
const (
	sshRunGuessedAccount = "guessed_account" // the run was against the account that signed in
	sshRunManyAccounts   = "many_accounts"   // the run went over many accounts and one of them opened
	sshRunSameSource     = "same_source"     // only the address links the run and the login
)

// processSSHAcceptedLocked handles an accepted login.
//
// Failures count over the whole window, whether they come in a burst or one every few minutes. Typing errors do
// not add up over the window because each successful sign-in settles the failures of its own account.
//
// Behind NAT one address stands for many people. A run is tied to the account that signed in when it was guessed
// itself or when the run covered many accounts, and that is reported per account. If only the address connects
// them (a job with a stale password next to a colleague who signs in), it is reported once per source and
// window, with lower confidence, and not at all for an account that already signed in from there.
func (w *LogTailWatcher) processSSHAcceptedLocked(win *sshSourceWindow, rec sshAuthRecord) (AnomalyEvent, bool) {
	acct := w.sshAccount(rec.user)
	run, known := win.failureRun(acct), win.knownAccount()
	login, seenBefore := win.logins[acct]
	if !seenBefore {
		if win.logins == nil {
			win.logins = make(map[sshAccountDigest]*sshLogin)
		}
		if len(win.logins) >= maxSSHLoginsPerSource {
			evictOldest(win.logins, func(l *sshLogin) time.Time { return l.span.last })
		}
		login = &sshLogin{name: sanitizeSSHAccount(rec.user)}
		win.logins[acct] = login
	}
	login.ip, login.method = rec.ip, rec.method
	login.span = login.span.extend(rec.ts)

	scope := ""
	if run.total >= sshRunMinFailures && !login.reported {
		guessable := !sshKeyMethod(rec.method)
		switch {
		case guessable && run.sameAccount >= sshRunMinFailures:
			scope = sshRunGuessedAccount
		case guessable && run.accounts >= sshMultiAccountMin && (!seenBefore || run.sameAccount > 0):
			scope = sshRunManyAccounts
		case !seenBefore && win.runReportedAt.IsZero():
			scope = sshRunSameSource
		}
	}
	if scope == "" {
		win.settle(acct)
		return w.sshLoginAfterWebLocked(win, login, rec.ts)
	}
	login.reported = true
	win.runReportedAt = rec.ts

	conf := 95
	if scope == sshRunSameSource {
		conf = 84
	}
	accounts := run.accounts
	if run.sameAccount > 0 {
		accounts++
	}
	onAccounts := "1 account"
	if accounts != 1 {
		onAccounts = fmt.Sprintf("%d accounts", accounts)
	}
	ev := w.newSSHLoginEvent(login, rec.ts, scope)
	ev.Category = CategoryAuthBruteForce
	ev.Severity = core.RiskCritical
	ev.Confidence = conf
	ev.Signals = []string{signalSSHAuthSuccess}
	if run.accounts >= sshMultiAccountMin {
		ev.Signals = append(ev.Signals, signalSSHMultiAccount)
	}
	ev.MITRE = []string{"T1078", "T1110"}
	ev.Summary = fmt.Sprintf("SSH login accepted for \"%s\" (%s) from %s after %d failed attempts on %s in %s",
		login.name, login.method, login.ip, run.total, onAccounts, rec.ts.Sub(run.first).Round(time.Second))
	ev.Metadata["ssh_failed_attempts"] = strconv.Itoa(run.total)
	ev.Metadata["ssh_failed_attempts_same_account"] = strconv.Itoa(run.sameAccount)
	ev.Metadata["ssh_failed_accounts"] = strconv.Itoa(accounts)
	hist := w.correlator.webHistoryBefore(login.ip, rec.ts)
	if hist.level > webHistoryNone {
		ev.Signals = append(ev.Signals, signalSSHLoginAfterWeb)
		ev.Metadata["prior_web_signals"] = strings.Join(hist.signals, ",")
		win.webReportedAt, win.webReported = rec.ts, hist.level
	}
	ev.Signals = dedupeSortedStrings(ev.Signals, 16)
	if scope != sshRunSameSource {
		w.news.notices = append(w.news.notices, Notice{
			Rule: core.RuleLiveSignedIn, At: rec.ts, Client: core.ClientKey(rec.ip), TargetID: w.targetID, LogHost: core.SanitizeUntrustedText(rec.host, 128),
			Evidence: map[string]any{"count": run.total, "signed_in_as": login.name},
		})
	}
	if known && hist.level <= webHistoryMinor {
		ev.AskFirst = core.AskKnownAccount
		return ev, true
	}
	return w.correlator.Correlate(ev), true
}

// sshLoginAfterWebLocked reports a login whose source was active on the web side in the window before ts.
//
// Severity follows what that activity was. After an exploit, a decoy hit, API or auth probing, or two different
// web stages the login is CRITICAL and categorized as an agent, because a working credential right after an attack
// on the same machine most likely came from it. After one stage of recon or failed web sign-ins the login is not
// evidence of its own: site owners scan their own site, or fail to sign in to it, and then connect over SSH to
// look. It takes the weight of the web activity, HIGH or MEDIUM, and its category. The category also puts it in
// the same coalescing group of the wake controller. In a group of its own it could be handled first, with a
// milder response, and the cooldown it starts would suppress the response to the web activity.
func (w *LogTailWatcher) sshLoginAfterWebLocked(win *sshSourceWindow, login *sshLogin, ts time.Time) (AnomalyEvent, bool) {
	hist := w.correlator.webHistoryBefore(login.ip, ts)
	if hist.level <= win.webReported {
		return AnomalyEvent{}, false
	}
	if hist.level < webHistoryStrong && login.span.first.Before(hist.first) {
		// The account was already in use from this address before the web activity began.
		return AnomalyEvent{}, false
	}
	win.webReportedAt, win.webReported = ts, hist.level

	ev := w.newSSHLoginEvent(login, ts, "web")
	ev.Signals = []string{signalSSHLoginAfterWeb}
	ev.MITRE = []string{"T1078", "T1595"}
	ev.Category = hist.category
	if ev.Category == "" || ev.Category == CategoryDistributedReplay { // a replay is grouped by path, not by source
		ev.Category = CategoryAuthBruteForce
	}
	ev.Severity = core.RiskHigh
	ev.AskFirst = hist.ask
	ev.Confidence = 72 // above the default minimum of 65, below the web events themselves
	switch hist.level {
	case webHistoryMinor:
		ev.Severity = core.RiskMedium
		ev.Confidence = 60
	case webHistoryStrong:
		ev.Category = CategoryAIPentestAgent
		ev.Severity = core.RiskCritical
		ev.Confidence = 92
		ev.Signals = append(ev.Signals, signalMultiPort)
	}
	ev.Signals = dedupeSortedStrings(ev.Signals, 16)
	prior := strings.Join(hist.signals, ",")
	ev.Metadata["prior_web_signals"] = prior
	ev.Summary = core.SanitizeUntrustedText(fmt.Sprintf("SSH login accepted for \"%s\" (%s) from %s after web activity from the same source: %s",
		login.name, login.method, login.ip, firstNonEmpty(prior, "no named signal")), 240)
	return ev, true
}

// recheckSSHLoginsLocked runs after a web event from ip. Each poll reads the SSH logs before the access logs, so
// the web activity that came before a login is often parsed after it. The caller submits the result behind the web
// events of the same batch.
func (w *LogTailWatcher) recheckSSHLoginsLocked(ip string) (AnomalyEvent, bool) {
	win, ok := w.sshSources[core.ClientKey(ip)]
	if !ok {
		return AnomalyEvent{}, false
	}
	logins := make([]*sshLogin, 0, len(win.logins))
	for _, login := range win.logins {
		logins = append(logins, login)
	}
	sort.Slice(logins, func(i, j int) bool {
		a, b := logins[i], logins[j]
		if !a.span.first.Equal(b.span.first) {
			return a.span.first.Before(b.span.first)
		}
		return a.name < b.name
	})
	// An account first seen after the web activity explains more than one that was in use before it.
	for _, login := range logins {
		if ev, ok := w.sshLoginAfterWebLocked(win, login, login.span.first); ok {
			return ev, true
		}
	}
	for _, login := range logins {
		if ev, ok := w.sshLoginAfterWebLocked(win, login, login.span.last); ok {
			return ev, true
		}
	}
	return AnomalyEvent{}, false
}

// keepLatestPerSource adds ev, replacing an earlier login event of the same source: a later one in the same batch
// is raised only for stronger web activity and covers the earlier one.
func keepLatestPerSource(events []AnomalyEvent, ev AnomalyEvent) []AnomalyEvent {
	for i := range events {
		if core.ClientKey(events[i].SourceIP) == core.ClientKey(ev.SourceIP) {
			events[i] = ev
			return events
		}
	}
	return append(events, ev)
}

func (w *LogTailWatcher) newSSHLoginEvent(login *sshLogin, ts time.Time, relation string) AnomalyEvent {
	return AnomalyEvent{
		ID:             "anom_" + core.ComputeFingerprint("anomaly.ssh_log", login.ip, fmt.Sprintf("%d:%s:%s", ts.UnixNano(), sshKindAccepted, relation))[:16],
		ObservedAt:     ts,
		Source:         SourceSSHLog,
		SourceIP:       login.ip,
		SourceVerified: true,
		TargetID:       w.targetID,
		Metadata: map[string]string{
			"ssh_event_kind": sshKindAccepted,
			"ssh_login_link": relation,
			metaSSHAccount:   login.name,
			metaSSHMethod:    login.method,
		},
	}
}

func sanitizeSSHAccount(name string) string {
	clean := strings.ReplaceAll(core.SanitizeUntrustedText(name, maxSSHAccountNameRunes), `"`, `'`)
	return firstNonEmpty(clean, "Unknown")
}

func dropWhile[T any](in []T, stale func(T) bool) []T {
	n := 0
	for n < len(in) && stale(in[n]) {
		n++
	}
	if n == 0 {
		return in
	}
	return append([]T(nil), in[n:]...)
}

func keepLast[T any](in []T, limit int) []T {
	if len(in) <= limit {
		return in
	}
	return append(in[:0], in[len(in)-limit:]...)
}

func evictOldest[K comparable, V any](m map[K]V, at func(V) time.Time) {
	var (
		oldest K
		when   time.Time
		found  bool
	)
	for k, v := range m {
		if t := at(v); !found || t.Before(when) {
			oldest, when, found = k, t, true
		}
	}
	if found {
		delete(m, oldest)
	}
}
