package dashboard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"net/http"
	"net/netip"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/forensics"
	"github.com/Link2theWorld/kyuu/internal/incident"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/topology"
	"github.com/Link2theWorld/kyuu/internal/traps"
	"github.com/Link2theWorld/kyuu/internal/wording"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
)

const (
	maxHomeEvents  = 12
	maxHomeSources = 5
	maxGrouped     = 300 // intrusions looked at for incidents
)

// Values of HomeResponse.Audit.
const (
	AuditNone    = "none"    // nothing was audited
	AuditRunning = "running" // the first audit runs
	AuditFailed  = "failed"  // the last audit stopped before it stored its results
)

// Audits are the regular audits of the process that serves the console.
type Audits interface {
	State() AuditState
	// Request has an audit begin now, or as soon as the one that runs has ended.
	Request()
}

// AuditState is what the console says about them.
type AuditState struct {
	First     bool      // no audit has ended yet
	Running   bool      // one runs now
	Requested bool      // the audit from Request has not ended
	Last      time.Time // when the last audit whose results are here began
	Failed    string    // why the latest one has no results, as the copy under "w:", when the store does not say it
	FailedAt  time.Time
}

// HomeResponse is returned by GET /api/v1/home. It carries everything the Web Console pages draw.
// It holds data and copy keys only: the browser writes the sentences in the chosen language.
type HomeResponse struct {
	GeneratedAt string                  `json:"generated_at"`
	Interactive bool                    `json:"interactive"`
	Identity    string                  `json:"identity"`             // the name under which this page approves actions
	Audit       string                  `json:"audit"`                // why there are no results; empty after an audit
	AuditWhy    string                  `json:"audit_why,omitempty"`  // why the last one failed, as the copy under "w:"
	Audits      *HomeAudits             `json:"audits"`               // null when this process has nothing to audit
	Locked      bool                    `json:"locked"`               // the terminal of this process asks for the passphrase of the vault
	Sample      bool                    `json:"sample"`               // the servers are those of kyuu demo
	Setup       *ServerSetup            `json:"setup"`                // null where this page cannot connect a server
	CFSetup     *CloudflareSetup        `json:"cf_setup,omitempty"`   // null where this page cannot connect Cloudflare
	Cloudflare  []HomeCloudflareZone    `json:"cloudflare,omitempty"` // connected Cloudflare zones
	Upkeep      *HomeUpkeep             `json:"upkeep,omitempty"`     // about KYUU itself; missing on a read-only page
	Commands    HomeCommands            `json:"commands"`
	Intrusions  []HomeIntrusion         `json:"intrusions"`
	Incidents   []HomeIncident          `json:"incidents"`
	Alerts      []HomeAlert             `json:"alerts"`
	Fixed       int                     `json:"fixed"` // problems that an audit found and a later one did not
	Ignored     []HomePast              `json:"ignored"`
	Repaired    []HomePast              `json:"repaired"` // the newest of Fixed
	Servers     []HomeServer            `json:"servers"`
	Checked     int                     `json:"checked"` // servers that the last audit read
	Missed      []HomeMiss              `json:"missed"`
	Sites       []HomeSite              `json:"sites"`
	Score       *int                    `json:"score"`
	Laws        []*int                  `json:"laws"`
	Hours       []int                   `json:"hours"`
	Days        []int                   `json:"days"`
	Probes      int                     `json:"probes"`
	Sources     []HomeSource            `json:"sources"`
	Events      []HomeEvent             `json:"events"`
	Decoys      []HomeDecoy             `json:"decoys"`
	LoginDecoys []HomeLoginDecoy        `json:"login_decoys"`
	Honeypots   *HomeHoneypots          `json:"honeypots,omitempty"` // missing when no server has honeypots
	Blocking    HomeBlocking            `json:"blocking"`
	Actions     []EnforcementActionView `json:"actions"`
	Abuse       *HomeAbuse              `json:"abuse,omitempty"` // missing when this process prepares no reports
	Record      *HomeRecord             `json:"record"`          // null for sample data and before the vault is open
	Engine      string                  `json:"engine"`
	Engines     []ChatEngine            `json:"engines"`
	TakesKey    bool                    `json:"takes_key,omitempty"`  // this page may enter an API key
	TakesCode   bool                    `json:"takes_code,omitempty"` // this page may choose a folder with source code
	TakesSite   bool                    `json:"takes_site,omitempty"` // this page may look at how a site is found
}

// HomeRecord is what the person has done with KYUU so far. It names no server and no address.
type HomeRecord struct {
	Since    string `json:"since"`    // day of the first of these, "2006-01-02"
	Fixed    int    `json:"fixed"`    // problems that an audit found and a later one did not
	Decoys   int    `json:"decoys"`   // decoys that were put in place
	Caught   int    `json:"caught"`   // different attackers that touched a decoy
	Reported int    `json:"reported"` // of these, the ones whose provider got a report
	Rank     int    `json:"rank"`     // 0 to 5
}

// HomeAudits is the state of the audits that this process runs.
type HomeAudits struct {
	Running bool   `json:"running"` // one was asked for on the page and has not ended
	Now     bool   `json:"now"`     // that one or a regular one runs
	Last    string `json:"last"`    // when the last one with results began, or empty; it did not read what an alert with an older Seen is about
}

// HomeCommands are KYUU commands for a terminal in the directory where this process was started.
type HomeCommands struct {
	Init     string `json:"init"`
	Setup    string `json:"setup"` // lists again what kyuu init listed
	Audit    string `json:"audit"`
	Sync     string `json:"sync"` // looks up the packages of the servers
	TrapPlan string `json:"trapPlan"`
	Serve    string `json:"serve"` // with the controls of the console
}

// HomeIntrusion groups every use of internal decoys by one address on one host. At and File describe the latest use.
// Steps marks which response steps are done.
type HomeIntrusion struct {
	ID       string `json:"id"`
	Count    int    `json:"count"`
	Host     string `json:"host"`
	IP       string `json:"ip"`
	Country  string `json:"cc"`
	At       string `json:"at"`
	Decoy    string `json:"decoy"`
	File     string `json:"file"`
	Steps    []bool `json:"steps"`
	Incident string `json:"incident"`
	Apart    bool   `json:"apart,omitempty"` // a person took it out of its incident

	// Of the latest use of a fake login, whose decoy is on Host.
	SeenOn     string `json:"seen_on"`     // the server that it was tried on
	FromServer string `json:"from_server"` // the server that it was tried from, when IP is the address of one

	Block   string       `json:"block,omitempty"`    // the action that blocks the address, or that waits for an answer
	NoBlock string       `json:"no_block,omitempty"` // see AddressBlock.Code
	Keep    string       `json:"keep,omitempty"`     // see AddressBlock.Keep
	ByHand  []HomeByHand `json:"by_hand,omitempty"`  // by step

	// Besides Block: the servers where KYUU does not block the address yet and can, and those where only the person can.
	BlockOn []string `json:"block_on,omitempty"`
	HandOn  []string `json:"hand_on,omitempty"`

	on []blockPlace // the server with the decoy first, then those that a fake login was tried on
}

// HomeIncident is one or more intrusions that probably have the same people behind them. Its ID is that of its first one.
type HomeIncident struct {
	ID         string   `json:"id"`
	Intrusions []string `json:"intrusions"` // newest first
	Hosts      []string `json:"hosts"`
	IPs        []string `json:"ips"`
	Why        []string `json:"why"` // what connects them, see package incident
	From       string   `json:"from"`
	At         string   `json:"at"`     // the last use of a decoy
	Probes     int      `json:"probes"` // that these addresses made at decoys on the outside
	Handled    bool     `json:"handled"`
}

// HomeAlert is one active finding. Rule and Vars select and fill the plain-language title.
type HomeAlert struct {
	ID       string            `json:"id"`
	Urgency  string            `json:"u"`
	Host     string            `json:"host"`
	Rule     string            `json:"rule"`
	Vars     map[string]string `json:"vars,omitempty"`
	Raw      string            `json:"raw"`
	Before   []core.PlanNote   `json:"before,omitempty"`
	Commands []string          `json:"cmd"`
	Tried    []core.PlanNote   `json:"tried,omitempty"`
	Confirm  []string          `json:"confirm,omitempty"`
	After    []core.PlanNote   `json:"after,omitempty"`
	Undo     []string          `json:"undo,omitempty"`
	Again    []string          `json:"again,omitempty"` // sees whether it is gone, where an audit cannot tell
	Since    string            `json:"since"`
	Seen     string            `json:"seen"` // the last audit that found it
	AI       string            `json:"ai,omitempty"`
	Ticket   string            `json:"ticket,omitempty"`
	Keys     []HomeKey         `json:"keys,omitempty"` // that the page asks about
	Law      int               `json:"law,omitempty"`  // which of the six areas it takes points from, the first being 1
}

// HomePast is a finding that is no alert now: a person ignores it, or the last audit did not find it again.
type HomePast struct {
	HomeAlert
	Until string `json:"until,omitempty"`       // when an ignored one comes back; empty: only when it gets worse
	False bool   `json:"false_alarm,omitempty"` // the person said that it is none, and not that it is meant to be so
}

// HomePort is a listening port. Alert is the ID of its most severe alert.
type HomePort struct {
	Name  string `json:"n"`
	Port  int    `json:"port"`
	Alert string `json:"a,omitempty"`
}

// HomeServer is one server with the ports the internet can reach and the ones it cannot. Why is the reason
// that the last audit could not read it, and Unread the parts that it could not read. With Setup, the commands
// that kyuu init lists make some of these parts readable, and with Sync the command of that name.
type HomeServer struct {
	ID     string     `json:"id"`
	Name   string     `json:"name,omitempty"` // that a person gave it
	OS     string     `json:"os,omitempty"`
	Open   []HomePort `json:"open"`
	Inside []HomePort `json:"inside"`
	Apps   []string   `json:"apps"`
	Why    string     `json:"why,omitempty"`
	How    string     `json:"how,omitempty"`  // how the connection failed when Why is "unreachable"
	Read   string     `json:"read,omitempty"` // when it was last read, with a How
	Unread []string   `json:"unread"`
	Gaps   []HomeGap  `json:"gaps,omitempty"` // why some of Unread were not read
	Setup  bool       `json:"setup,omitempty"`
	Sync   bool       `json:"sync,omitempty"`
	Pot    bool       `json:"honeypot,omitempty"` // its owner put honeypots there

	Address string `json:"address,omitempty"`

	Provider    string `json:"provider,omitempty"`     // where it is rented, see providers.go
	ProviderSet bool   `json:"provider_set,omitempty"` // a person said so
}

// HomeSource counts the last 24 hours of probes from one country.
type HomeSource struct {
	Country string `json:"cc"`
	Count   int    `json:"n"`
}

// HomeEvent is one recent decoy event.
type HomeEvent struct {
	ID      string `json:"id,omitempty"`
	At      string `json:"at"`
	Kind    string `json:"kind"` // "intrusion" | "probe"
	Decoy   string `json:"n"`
	IP      string `json:"ip"`
	Country string `json:"cc"`
	Path    string `json:"path"`

	FromServer string `json:"from_server,omitempty"` // see HomeIntrusion
}

// HomeDecoy is one deployed decoy.
type HomeDecoy struct {
	Kind string `json:"n"` // "dEnv" | "dDoc" | "dWeb" | "dKey" | "dLogin"
	Host string `json:"host"`
	Used bool   `json:"used"`
	Hits int    `json:"hits"`
}

// HomeLoginDecoy is a file on Server with a fake login for PointsTo. KYUU sees its use in the login log of PointsTo.
type HomeLoginDecoy struct {
	ID       string `json:"id"`
	Server   string `json:"server"`
	PointsTo string `json:"points_to"`
	File     string `json:"file"`
	State    string `json:"state"` // "on", "checking" before the first look or long after the last one, or "blind"
	// Why is "no_log", "old_script", "unreachable", "login", "locked" or "gone" for "blind", and "cut" for "on" when a part of
	// the log may be missing.
	Why      string `json:"why"`
	Alone    bool   `json:"alone"` // it points to its own server, as there is no other
	PlacedAt string `json:"placed_at"`
	ReadAt   string `json:"read_at"` // when KYUU last read the log
	Used     bool   `json:"used"`
}

func (s *Server) handleAPIHome(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api/v1/home" {
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	s.writeHome(w, r, http.StatusOK)
}

func (s *Server) writeHome(w http.ResponseWriter, r *http.Request, status int) {
	home, err := s.homeFor(r)
	if err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, s.bundle.msg(KeyErrorLoadFailed))
		return
	}
	s.writeJSON(w, status, home)
}

// homeFor is home with what only the computer of KYUU may see or change.
func (s *Server) homeFor(r *http.Request) (HomeResponse, error) {
	home, err := s.buildHome(r.Context(), requestAuditActor(r))
	if err != nil {
		return home, err
	}
	if s.chatEnabled() && s.cfg.Servers != nil && OnThisComputer(r) {
		setup := s.cfg.Servers.ServerSetup()
		home.Setup = &setup
	}
	if s.chatEnabled() && s.cfg.Cloudflare != nil && OnThisComputer(r) {
		cfSetup := s.cfg.Cloudflare.CloudflareSetup()
		if cfSetup.ReadURL == "" {
			cfSetup.ReadURL = CloudflareReadTokenURL()
		}
		if cfSetup.WAFURL == "" {
			cfSetup.WAFURL = CloudflareWAFTokenURL()
		}
		home.CFSetup = &cfSetup
	}
	if s.chatEnabled() && s.cfg.Upkeep != nil {
		upkeep := s.cfg.Upkeep.UpkeepState()
		upkeep.Here = OnThisComputer(r)
		home.Upkeep = &upkeep
	}
	home.TakesKey = s.takesAPIKey(r) && slices.ContainsFunc(home.Engines, func(e ChatEngine) bool { return e.ID == "api" })
	home.TakesSite = s.chatEnabled() && s.cfg.Sites != nil && !s.cfg.Sample && OnThisComputer(r)
	home.TakesCode = s.takesAPIKey(r) && (home.Engine == "claude-code" || home.Engine == "codex") // see llm.CanUseTools
	return home, nil
}

// handleAPIAudits has the regular audit begin now: POST /api/v1/audits.
func (s *Server) handleAPIAudits(w http.ResponseWriter, r *http.Request) {
	if !s.allowMutation(w, r) {
		return
	}
	if s.cfg.Audits == nil {
		s.writeJSONError(w, http.StatusConflict, "This console has nothing to audit")
		return
	}
	if err := s.recordConsoleLedger("dashboard.audit", "targets", requestAuditActor(r), nil); err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
		return
	}
	s.cfg.Audits.Request()
	s.PublishEvent(StreamEvent{Kind: "mission_progress", Summary: "Audit requested"})
	s.writeHome(w, r, http.StatusAccepted)
}

// Home returns the data behind GET /api/v1/home.
func (s *Server) Home(ctx context.Context) (HomeResponse, error) { return s.buildHome(ctx, "") }

func (s *Server) buildHome(ctx context.Context, actor string) (HomeResponse, error) {
	now := s.now()
	var audits AuditState // read before the results: they are complete when the first audit has ended
	if s.cfg.Audits != nil {
		audits = s.cfg.Audits.State()
	}
	// An audit stores its facts last: when they are here, so are its findings.
	facts, err := s.cfg.Store.ListFacts(ctx, "", "")
	if err != nil {
		return HomeResponse{}, err
	}
	cov, err := s.cfg.Coverage(ctx)
	if err != nil {
		return HomeResponse{}, err
	}
	findings, err := s.cfg.Store.ListFindings(ctx, store.FindingFilter{})
	if err != nil {
		return HomeResponse{}, err
	}
	alerts := s.homeAlerts(findings, s.keyQuestions(facts))
	ignored := s.ignoredAlerts(findings)
	audit := ""
	switch {
	case audits.First && !slices.ContainsFunc(findings, func(f core.Finding) bool { return !f.Live() }):
		audit = AuditRunning
		facts, cov = nil, core.Coverage{}
	case !cov.Audited:
		audit = AuditNone
	}
	read, err := s.cfg.Store.LastRead(ctx)
	if err != nil {
		return HomeResponse{}, err
	}
	lastRead := map[string]time.Time{}
	for target, at := range read {
		if id := serverID(target); at.After(lastRead[id]) {
			lastRead[id] = at
		}
		if at.After(audits.FailedAt) {
			audits.Failed = "" // another KYUU has audited since, as in a terminal
		}
	}
	facts, findings = cov.Read(facts, findings)
	if audit == "" && len(facts)+len(findings)+len(cov.FailedSources) == 0 {
		audit = AuditNone // the servers that were audited are gone
	}
	fixed := 0
	for _, f := range findings {
		// An unconfirmed change also goes away by coming undone.
		if f.Status == core.StatusFixed && !f.Live() && f.RuleID != zerotrust.RuleUnconfirmedChange {
			fixed++
		}
	}

	decoys, err := s.cfg.Store.ListTraps(ctx, "", false)
	if err != nil {
		return HomeResponse{}, err
	}
	events, err := s.cfg.Store.ListTrapEvents(ctx, store.TrapEventFilter{ExcludeSelfTest: true, Brief: true})
	if err != nil {
		return HomeResponse{}, err
	}
	topo, err := s.topologyOf(ctx, facts, findings, topology.FilterOptions{}, false)
	if err != nil {
		return HomeResponse{}, err
	}
	defense, err := s.buildDefense(ctx, actor)
	if err != nil {
		return HomeResponse{}, err
	}

	out := HomeResponse{
		GeneratedAt: now.Format(time.RFC3339),
		Interactive: s.interactiveEnabled(),
		Identity:    actor,
		Audit:       audit,
		Locked:      s.cfg.Locked != nil && s.cfg.Locked(),
		Sample:      s.cfg.Sample,
		Commands: HomeCommands{
			Init:     s.command("init"),
			Setup:    s.command("init", "--ssh-key-only"),
			Audit:    s.command("audit"),
			Sync:     s.command("intel", "sync", "--inventory"),
			TrapPlan: s.command("trap", "plan"),
			Serve:    s.command("serve", "--dashboard", "--dashboard-interactive"),
		},
		Alerts:   alerts,
		Fixed:    fixed,
		Ignored:  ignored,
		Repaired: s.repairedAlerts(findings),
		Checked:  core.HostsRead(facts),
		Missed:   []HomeMiss{},
		Actions:  defense.RecentActions,
		Blocking: defense.Blocking,
		Engine:   "rules",
		Engines:  []ChatEngine{},

		LoginDecoys: []HomeLoginDecoy{},
	}
	if s.cfg.Audits != nil {
		out.Audits = &HomeAudits{Running: audits.Requested, Now: audits.Running || audits.Requested}
		last := audits.Last
		if last.IsZero() && audit == "" { // the results are of a KYUU that ran before this one
			for _, at := range lastRead {
				if at.After(last) && !at.After(now) { // the clock of a server can be ahead
					last = at
				}
			}
		}
		if !last.IsZero() {
			out.Audits.Last = last.UTC().Format(time.RFC3339)
		}
	}

	zt := s.buildZeroTrustView(facts, findings, now)
	if zt.HasScore {
		score := zt.Score
		out.Score = &score
	}
	out.Laws = make([]*int, 0, len(zt.Laws))
	for i, law := range zt.Laws {
		for j := range out.Alerts {
			a := &out.Alerts[j]
			if a.Law == 0 && slices.ContainsFunc(law.FindingIDs, func(id string) bool { return strings.HasPrefix(id, a.ID) }) {
				a.Law = i + 1
			}
		}
		if law.SegmentKind == "na" {
			out.Laws = append(out.Laws, nil)
			continue
		}
		out.Laws = append(out.Laws, law.Score)
	}

	var steps map[string]IntrusionProgress
	if s.cfg.Chat != nil {
		steps = s.cfg.Chat.IntrusionSteps()
		out.Engine, out.Engines = s.cfg.Chat.Engines()
	}
	verified, err := s.cfg.Store.VerifiedTrapEvents(ctx)
	if err != nil {
		return HomeResponse{}, err
	}
	logins, err := s.cfg.Store.LoginDecoys(ctx)
	if err != nil {
		return HomeResponse{}, err
	}
	for i, t := range decoys {
		if at := slices.IndexFunc(logins, func(l core.LoginDecoy) bool { return l.TrapID == t.ID }); at >= 0 {
			decoys[i].Location = logins[at].File // only the page says where these are
		}
	}
	used := s.fillDecoyActivity(&out, decoys, events, verified, steps, defense.blockOf, now)
	if s.cfg.LoginDecoys != nil {
		placed, err := s.cfg.LoginDecoys(ctx)
		if err != nil {
			return HomeResponse{}, err
		}
		for _, l := range placed {
			l.Used = used[l.ID]
			out.LoginDecoys = append(out.LoginDecoys, l)
		}
	}
	var names []string
	out.Servers, names = homeServers(topo.Graph, out.Alerts)
	out.addMissed(cov, facts)
	if audits.Failed != "" { // a full disk does not let KYUU store that
		out.Audit, out.AuditWhy = AuditFailed, audits.Failed
	}
	out.addByHand()
	for i := range out.Servers {
		if at := lastRead[out.Servers[i].ID]; out.Servers[i].How != "" && !at.IsZero() {
			out.Servers[i].Read = formatTimestampUTC(at, now)
		}
	}
	if err := s.addHoneypots(ctx, &out, facts); err != nil {
		return HomeResponse{}, err
	}
	if out.Cloudflare, err = s.homeCloudflareZones(ctx, facts, now); err != nil {
		return HomeResponse{}, err
	}
	zones := make([]string, 0, len(out.Cloudflare))
	for _, z := range out.Cloudflare {
		zones = append(zones, z.Name)
	}
	out.Sites = s.addSearch(homeSites(names, zones))
	slices.SortFunc(out.Sites, func(a, b HomeSite) int { return strings.Compare(a.ID, b.ID) })
	if err := s.addLabels(ctx, &out, s.serverAddresses(topo.Graph)); err != nil {
		return HomeResponse{}, err
	}

	var reports []core.AbuseReport
	switch {
	case s.cfg.Abuse != nil:
		reports, err = s.cfg.Store.ListAbuseReports(ctx)
		if err != nil {
			return HomeResponse{}, err
		}
		out.Abuse = s.homeAbuseFrom(reports)
	case !out.Sample && !out.Locked:
		reports, err = s.cfg.Store.ListAbuseReports(ctx, core.AbuseSent, core.AbuseByHand)
		if err != nil {
			return HomeResponse{}, err
		}
	}
	if !out.Sample && !out.Locked {
		out.Record, err = s.homeRecord(ctx, out.Checked, facts, findings, fixed, decoys, used, events, reports, defense.Blocking.Owners, now)
		if err != nil {
			return HomeResponse{}, err
		}
	}
	return out, nil
}

func (s *Server) homeRecord(
	ctx context.Context,
	checked int,
	facts []core.Fact,
	findings []core.Finding,
	fixed int,
	decoys []core.IssuedTrap,
	used map[string]bool,
	events []core.TrapTriggerEvent,
	reports []core.AbuseReport,
	liveOwners []HomeOwner,
	now time.Time,
) (*HomeRecord, error) {
	hist, err := s.cfg.Store.RecordHistory(ctx)
	if err != nil {
		return nil, err
	}
	own, err := s.recordOwnPrefixes(ctx, liveOwners)
	if err != nil {
		return nil, err
	}

	earliest := hist.Since
	earlier := func(t time.Time) {
		if !t.IsZero() && (earliest.IsZero() || t.Before(earliest)) {
			earliest = t.UTC()
		}
	}

	audited := checked > 0 || hist.Audited
	if checked > 0 {
		for _, f := range facts {
			if f.Kind == "host.meta" {
				earlier(f.CollectedAt)
			}
		}
	}
	for _, f := range findings {
		if f.Status == core.StatusFixed && !f.Live() && f.RuleID != zerotrust.RuleUnconfirmedChange {
			earlier(f.FirstSeenAt)
		}
	}

	decoysCount := 0
	for _, t := range decoys {
		if !t.Active && !used[t.ID] {
			continue
		}
		decoysCount++
		earlier(t.CreatedAt)
	}

	caught := make(map[string]bool)
	for _, ev := range events {
		if ev.SelfTest || ev.PublicScanner || ev.TriggeredAt.After(now) {
			continue
		}
		intrusion := ev.Tier == core.TrapTierInternal && ev.Kind == core.TrapEventIntrusion
		probe := ev.Tier == core.TrapTierExternal && ev.Kind == core.TrapEventRecon
		if !intrusion && !probe {
			continue
		}
		src := strings.TrimSpace(ev.SourceIP)
		if src == "" {
			continue
		}
		if p, err := core.ParseAddrOrPrefix(src); err == nil && slices.ContainsFunc(own, p.Overlaps) {
			continue
		}
		caught[core.ClientKey(src)] = true
		earlier(ev.TriggeredAt)
	}

	reported := 0
	for _, r := range reports {
		if r.Status != core.AbuseSent && r.Status != core.AbuseByHand {
			continue
		}
		reported++
		if !r.SentAt.IsZero() {
			earlier(r.SentAt)
		} else {
			earlier(r.CreatedAt)
		}
	}

	rec := &HomeRecord{
		Fixed:    fixed + hist.Fixed,
		Decoys:   decoysCount,
		Caught:   len(caught) + hist.Caught,
		Reported: reported,
	}
	if !earliest.IsZero() {
		rec.Since = earliest.UTC().Format("2006-01-02")
	}
	if audited {
		rec.Rank = 1
		if rec.Fixed > 0 {
			rec.Rank = 2
			if rec.Decoys > 0 {
				rec.Rank = 3
				if rec.Caught > 0 {
					rec.Rank = 4
					if rec.Reported > 0 {
						rec.Rank = 5
					}
				}
			}
		}
	}
	return rec, nil
}

// recordOwnPrefixes lists the owner and allowlisted networks excluded from HomeRecord.Caught.
func (s *Server) recordOwnPrefixes(ctx context.Context, liveOwners []HomeOwner) ([]netip.Prefix, error) {
	var out []netip.Prefix
	add := func(raw string) {
		if p, err := core.ParseAddrOrPrefix(raw); err == nil {
			out = append(out, p)
		}
	}
	if s.cfg.AppConfig != nil {
		for _, raw := range s.cfg.AppConfig.Enforcement.AllowCIDRs {
			add(raw)
		}
		for _, raw := range s.cfg.AppConfig.AutoDefense.IgnoreCIDRs {
			add(raw)
		}
		for _, t := range s.cfg.AppConfig.Targets {
			add(t.Host)
			add(t.PublicIP)
		}
	}
	owners, err := s.cfg.Store.Owners(ctx)
	if err != nil {
		return nil, err
	}
	for _, o := range owners {
		if !o.Removed && o.How != core.SeenVisitors {
			add(o.Address)
		}
	}
	for _, o := range liveOwners {
		if o.How != core.SeenVisitors {
			add(o.Address)
		}
	}
	return out, nil
}

func (s *Server) command(args ...string) string {
	if s.cfg.Command == nil {
		return "kyuu " + strings.Join(args, " ")
	}
	return s.cfg.Command(args...)
}

func urgencyOf(sev core.RiskLevel) string {
	switch {
	case sev.Urgent():
		return "now"
	case sev == core.RiskHigh:
		return "soon"
	default:
		return "later"
	}
}

// checksAgain returns the command that looks for f again when the audits do not look for it.
func (s *Server) checksAgain(f core.Finding) []string {
	if f.Module != forensics.ModuleName || f.Live() || f.Asset.Host == "" {
		return nil
	}
	return []string{s.command("defend", f.Asset.Host, "--mode", "hunt")}
}

func (s *Server) homeAlerts(findings []core.Finding, questions *keyQuestions) []HomeAlert {
	active := make([]core.Finding, 0, len(findings))
	for _, f := range findings {
		if s.ignored(f) || f.Status == core.StatusFixed || !isAlert(f) {
			continue
		}
		active = append(active, f)
	}
	out := make([]HomeAlert, 0, len(active))
	for _, f := range core.RankFindings(active) {
		f, keys, ok := questions.of(f)
		if !ok {
			continue
		}
		a := s.homeAlert(f)
		a.Keys = keys
		out = append(out, a)
	}
	sort.SliceStable(out, func(i, j int) bool { return urgencyRank(out[i].Urgency) < urgencyRank(out[j].Urgency) })
	return out
}

// homeAlert describes a finding as an alert.
func (s *Server) homeAlert(f core.Finding) HomeAlert {
	v := s.buildFindingView(f)
	commands := v.Commands
	if commands == nil {
		commands = []string{}
	}
	return HomeAlert{
		ID:       v.ShortID,
		Urgency:  urgencyOf(v.Severity),
		Host:     v.AssetLabel,
		Rule:     v.RuleID,
		Vars:     wording.AlertVars(f),
		Raw:      v.Title,
		Before:   v.Before,
		Commands: commands,
		Tried:    v.Tried,
		Confirm:  v.Confirm,
		After:    v.After,
		Undo:     v.Undo,
		Again:    s.checksAgain(f),
		Since:    formatTimestampUTC(f.FirstSeenAt, s.now()),
		Seen:     formatTimestampUTC(f.LastSeenAt, s.now()),
		AI:       v.AIExplanation,
		Ticket:   v.TicketURL,
	}
}

func urgencyRank(u string) int {
	switch u {
	case "now":
		return 0
	case "soon":
		return 1
	default:
		return 2
	}
}

func homeServers(graph topology.AssetGraph, alerts []HomeAlert) ([]HomeServer, []string) {
	rank := make(map[string]int, len(alerts))
	for i, a := range alerts {
		rank[a.ID] = i
	}
	worst := func(ids []string) string {
		best := ""
		for _, id := range ids {
			if r, ok := rank[id]; ok && (best == "" || r < rank[best]) {
				best = id
			}
		}
		return best
	}

	index := make(map[string]*HomeServer)
	var order []string
	for _, n := range graph.Nodes {
		// Only machines KYUU has looked at from inside or outside. Accounts and bare upstream addresses are not servers.
		if n.Kind != topology.NodeHost || (n.Metadata["os_id"] == "" && n.Metadata["hostname"] == "" && n.Metadata["public_ip"] == "") {
			continue
		}
		id := firstNonEmpty(n.TargetID, n.Host, n.Label)
		if index[id] != nil {
			continue
		}
		index[id] = &HomeServer{
			ID:     escapeUntrustedField(id, 64),
			OS:     osName(firstNonEmpty(n.Metadata["os_id"], n.Sublabel)),
			Open:   []HomePort{},
			Inside: []HomePort{},
			Apps:   []string{},
			Unread: []string{},
		}
		order = append(order, id)
	}

	siteSet := make(map[string]bool)
	for _, n := range graph.Nodes {
		if n.Kind == topology.NodeDomain {
			siteSet[escapeUntrustedField(firstNonEmpty(n.Host, n.Label), 120)] = true
			continue
		}
		srv := index[firstNonEmpty(n.TargetID, n.Host)]
		if srv == nil {
			continue
		}
		if n.Kind == topology.NodeContainer {
			srv.Apps = append(srv.Apps, escapeUntrustedField(firstNonEmpty(n.Metadata["container_name"], n.Label), 60))
			continue
		}
		if n.Port <= 0 || (n.Kind != topology.NodePortService && n.Kind != topology.NodeAIService) {
			continue
		}
		p := HomePort{
			Name:  escapeUntrustedField(wording.ServiceName(n.Metadata["service"], n.Metadata["process"], n.Metadata["ai_service"], n.Port), 40),
			Port:  n.Port,
			Alert: worst(n.FindingIDs),
		}
		switch core.ReachabilityLevel(n.Exposure) {
		case core.ReachPublicVerified, core.ReachPublicInferred:
			srv.Open = append(srv.Open, p)
		default:
			srv.Inside = append(srv.Inside, p)
		}
	}

	// An alert about a service on a port belongs on that port, even when the graph files it under the host.
	byPort := make(map[string]string)
	for _, a := range alerts {
		if a.Vars["port"] == "" {
			continue
		}
		if key := a.Host + ":" + a.Vars["port"]; byPort[key] == "" {
			byPort[key] = a.ID
		}
	}

	sort.Strings(order)
	servers := make([]HomeServer, 0, len(order))
	for _, id := range order {
		srv := index[id]
		for i, p := range srv.Open {
			if p.Alert == "" {
				srv.Open[i].Alert = byPort[srv.ID+":"+strconv.Itoa(p.Port)]
			}
		}
		sort.Slice(srv.Open, func(i, j int) bool {
			a, b := srv.Open[i], srv.Open[j]
			if (a.Alert == "") != (b.Alert == "") {
				return a.Alert != ""
			}
			return a.Port < b.Port
		})
		sort.Slice(srv.Inside, func(i, j int) bool { return srv.Inside[i].Port < srv.Inside[j].Port })
		sort.Strings(srv.Apps)
		servers = append(servers, *srv)
	}
	delete(siteSet, "")
	return servers, slices.Collect(maps.Keys(siteSet))
}

// serverAddresses returns the public address of each server by its ID on the page.
func (s *Server) serverAddresses(graph topology.AssetGraph) map[string]string {
	out := make(map[string]string)
	if s.cfg.AppConfig != nil {
		for _, t := range s.cfg.AppConfig.Targets {
			out[serverID(t.ID)] = firstNonEmpty(t.PublicIP, t.Host)
		}
	}
	for _, n := range graph.Nodes {
		if ip := n.Metadata["public_ip"]; n.Kind == topology.NodeHost && ip != "" {
			out[escapeUntrustedField(firstNonEmpty(n.TargetID, n.Host, n.Label), 64)] = ip
		}
	}
	return out
}

var osNames = map[string]string{
	"ubuntu": "Ubuntu", "debian": "Debian", "centos": "CentOS", "rhel": "Red Hat", "fedora": "Fedora", "rocky": "Rocky Linux",
	"almalinux": "AlmaLinux", "alpine": "Alpine", "amzn": "Amazon Linux", "arch": "Arch Linux", "windows": "Windows", "darwin": "macOS",
	"opensuse-leap": "openSUSE", "sles": "SUSE", "ol": "Oracle Linux",
}

func osName(id string) string {
	key := strings.ToLower(strings.TrimSpace(id))
	if name, ok := osNames[key]; ok {
		return name
	}
	if strings.HasPrefix(key, "windows") {
		return "Windows"
	}
	return escapeUntrustedField(id, 24)
}

// IntrusionProgress records the response steps marked done for one HomeIntrusion.
type IntrusionProgress struct {
	Done      [intrusionStepCount]bool `json:"done"`
	UpdatedAt time.Time                `json:"updated_at"`
	Apart     bool                     `json:"apart,omitempty"` // a person took it out of its incident
}

// Steps returns the marked steps. A decoy used again after every step was done starts over.
func (p IntrusionProgress) Steps(lastUse time.Time) []bool {
	if p.Done == [intrusionStepCount]bool{true, true, true, true} && lastUse.After(p.UpdatedAt) {
		return make([]bool, intrusionStepCount)
	}
	return append([]bool(nil), p.Done[:]...)
}

// IntrusionID identifies the intrusion by ip on host.
func IntrusionID(host, ip string) string {
	sum := sha256.Sum256([]byte(host + "|" + ip))
	return hex.EncodeToString(sum[:6])
}

// DecoyUse returns the host, address and IntrusionID of a use of an internal decoy. ok is false for
// probes, self-tests and scanner noise.
func DecoyUse(ev core.TrapTriggerEvent, trap core.IssuedTrap) (host, ip, id string, ok bool) {
	if ev.SelfTest || ev.PublicScanner || ev.Tier != core.TrapTierInternal || ev.Kind != core.TrapEventIntrusion {
		return "", "", "", false
	}
	host = escapeUntrustedField(firstNonEmpty(ev.Host, trap.Host, trap.TargetID), 64)
	ip = escapeUntrustedField(ev.SourceIP, 64)
	return host, ip, IntrusionID(host, ip), true
}

// probedPath leaves a plain path as it was asked for: only a whole address could be clicked.
func probedPath(raw string) string {
	if strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "//") && !strings.Contains(raw, "://") {
		return raw
	}
	return core.DefangURL(firstNonEmpty(raw, "/"))
}

func decoyKind(pluginID string) string {
	switch strings.TrimPrefix(pluginID, "trap.") {
	case strings.TrimPrefix(traps.PluginIDFakeOpsDoc, "trap."):
		return "dDoc"
	case strings.TrimPrefix(traps.PluginIDProxyRoute, "trap."):
		return "dWeb"
	case strings.TrimPrefix(traps.PluginIDAWSCanary, "trap."):
		return "dKey"
	case strings.TrimPrefix(traps.PluginIDLogin, "trap."):
		return "dLogin"
	default:
		return "dEnv"
	}
}

// countryCode returns an ISO 3166 alpha-2 code, or "" when the event carries none.
func countryCode(raw string) string {
	c := strings.ToUpper(strings.TrimSpace(raw))
	if len(c) != 2 || c[0] < 'A' || c[0] > 'Z' || c[1] < 'A' || c[1] > 'Z' {
		return ""
	}
	return c
}

// addNew appends a value that is not in the list yet, up to a number that an attacker cannot raise.
func addNew(list []string, v string) []string {
	if v == "" || len(list) >= 32 || slices.Contains(list, v) {
		return list
	}
	return append(list, v)
}

// incidentsOf groups the intrusions, which come newest first. Very old ones stay alone.
func incidentsOf(intrusions []HomeIntrusion, attacks map[string]*incident.Attack, probes map[string]int) []HomeIncident {
	list := make([]incident.Attack, min(len(intrusions), maxGrouped))
	at := make(map[string]*HomeIntrusion, len(intrusions))
	for i := range intrusions {
		at[intrusions[i].ID] = &intrusions[i]
		if i < len(list) {
			list[i] = *attacks[intrusions[i].ID]
		}
	}
	groups := incident.Group(list)
	for _, x := range intrusions[len(list):] {
		groups = append(groups, incident.Incident{ID: x.ID, Attacks: []string{x.ID}})
	}
	out := make([]HomeIncident, 0, len(groups))
	for _, in := range groups {
		view := HomeIncident{ID: in.ID, Intrusions: in.Attacks, Hosts: []string{}, IPs: []string{}, Why: append([]string{}, in.Why...), Handled: true}
		first := attacks[in.ID].First
		view.From, view.At = first.UTC().Format(time.RFC3339), at[in.Attacks[0]].At
		for _, id := range in.Attacks {
			x := at[id]
			x.Incident, x.Apart = in.ID, attacks[id].Apart
			view.Handled = view.Handled && !slices.Contains(x.Steps, false)
			if !slices.Contains(view.Hosts, x.Host) {
				view.Hosts = append(view.Hosts, x.Host)
			}
			if !slices.Contains(view.IPs, x.IP) {
				view.IPs = append(view.IPs, x.IP)
				view.Probes += probes[x.IP]
			}
		}
		out = append(out, view)
	}
	return out
}

func (s *Server) fillDecoyActivity(out *HomeResponse, decoys []core.IssuedTrap, events []core.TrapTriggerEvent, verified map[string]bool, steps map[string]IntrusionProgress, blockOf func(core.IntrusionAlert) AddressBlock, now time.Time) map[string]bool {
	byID := make(map[string]core.IssuedTrap, len(decoys))
	byToken := make(map[string]core.IssuedTrap, len(decoys))
	for _, t := range decoys {
		byID[t.ID] = t
		byToken[t.TokenID] = t
	}

	out.Intrusions = []HomeIntrusion{}
	out.Events = []HomeEvent{}
	out.Hours = make([]int, 24)
	out.Days = make([]int, 7)
	hits := make(map[string]int)
	used := make(map[string]bool)
	countries := make(map[string]int)

	attacks := make(map[string]*incident.Attack)              // by intrusion ID
	logins := make(map[string]map[string]core.IntrusionAlert) // by intrusion ID, the last one on each server
	probes := make(map[string]int)                            // by address
	seen := make(map[string]int)

	sort.SliceStable(events, func(i, j int) bool { return events[i].TriggeredAt.After(events[j].TriggeredAt) })
	for _, ev := range events {
		if ev.SelfTest || ev.PublicScanner || ev.TriggeredAt.After(now) {
			continue
		}
		trap, ok := byID[ev.TrapID]
		if !ok {
			trap = byToken[ev.TokenID]
		}
		host, ip, id, intrusion := DecoyUse(ev, trap)
		probe := ev.Tier == core.TrapTierExternal && ev.Kind == core.TrapEventRecon
		if !intrusion && !probe {
			continue
		}
		cc := countryCode(ev.Country)
		if trap.ID != "" {
			hits[trap.ID]++
		}
		if probe {
			probes[ev.SourceIP]++
			age := now.Sub(ev.TriggeredAt)
			if h := int(age / time.Hour); h < 24 {
				out.Hours[23-h]++
				out.Probes++
				countries[cc]++
			}
			if d := int(age / (24 * time.Hour)); d < 7 {
				out.Days[6-d]++
			}
			if len(out.Events) == maxHomeEvents {
				continue
			}
		}

		at := ev.TriggeredAt.UTC().Format(time.RFC3339)
		view := HomeEvent{ID: escapeUntrustedField(ev.ID, 64), At: at, Kind: "probe", Decoy: decoyKind(trap.PluginID), IP: escapeUntrustedField(ev.SourceIP, 64), Country: cc, Path: escapeUntrustedField(probedPath(ev.RoutePath), 80)}
		if intrusion {
			used[trap.ID] = true
			view.Kind = "intrusion"
			view.Path = escapeUntrustedField(core.DefangURL(trap.Location), 120)
			view.FromServer = escapeUntrustedField(ev.Headers[core.LoginFromServerHeader], 64)
			attack := attacks[id]
			if attack == nil {
				attack = &incident.Attack{ID: id, Host: host, IP: ip, Last: ev.TriggeredAt, Apart: steps[id].Apart}
				attacks[id] = attack
			}
			attack.First = ev.TriggeredAt // the events are newest first
			attack.Verified = attack.Verified || verified[ev.ID]
			attack.Decoys = addNew(attack.Decoys, firstNonEmpty(ev.TokenID, trap.TokenID))
			attack.Tools = addNew(attack.Tools, ev.UserAgent)
			attack.ReadBy = addNew(attack.ReadBy, traps.ReadNetwork(ev))
			tried := ""
			if ev.Headers[core.LoginFromServerHeader] == "" {
				tried = escapeUntrustedField(ev.Headers[core.LoginSeenOnHeader], 64)
			}
			if _, known := logins[id][tried]; tried != "" && !known {
				if logins[id] == nil {
					logins[id] = make(map[string]core.IntrusionAlert)
				}
				logins[id][tried] = traps.BuildIntrusionAlert(trap, ev)
			}
			if i, ok := seen[id]; ok {
				out.Intrusions[i].Count++
				out.Intrusions[i].goesTo(tried)
			} else {
				seen[id] = len(out.Intrusions)
				x := HomeIntrusion{
					ID:      id,
					Count:   1,
					Host:    host,
					IP:      ip,
					Country: cc,
					At:      at,
					Decoy:   decoyKind(trap.PluginID),
					File:    escapeUntrustedField(path.Base(strings.ReplaceAll(trap.Location, `\`, "/")), 80),
					Steps:   steps[id].Steps(ev.TriggeredAt),

					SeenOn:     escapeUntrustedField(ev.Headers[core.LoginSeenOnHeader], 64),
					FromServer: view.FromServer,
				}
				x.goesTo(firstNonEmpty(trap.TargetID, host))
				x.goesTo(tried)
				if x.Keep = KeepUnknown; blockOf != nil {
					x.can(blockOf(traps.BuildIntrusionAlert(trap, ev)))
				}
				out.Intrusions = append(out.Intrusions, x)
			}
		}
		if len(out.Events) < maxHomeEvents {
			out.Events = append(out.Events, view)
		}
	}

	for i := range out.Intrusions {
		x := &out.Intrusions[i]
		for _, use := range logins[x.ID] {
			if blockOf != nil {
				x.can(blockOf(use))
			}
		}
		x.addBlock(out.Actions, steps[x.ID].UpdatedAt)
	}
	out.Incidents = incidentsOf(out.Intrusions, attacks, probes)

	out.Sources = make([]HomeSource, 0, len(countries))
	for cc, n := range countries {
		out.Sources = append(out.Sources, HomeSource{Country: cc, Count: n})
	}
	sort.Slice(out.Sources, func(i, j int) bool {
		if out.Sources[i].Count != out.Sources[j].Count {
			return out.Sources[i].Count > out.Sources[j].Count
		}
		return out.Sources[i].Country < out.Sources[j].Country
	})
	if len(out.Sources) > maxHomeSources {
		out.Sources = out.Sources[:maxHomeSources]
	}

	out.Decoys = make([]HomeDecoy, 0, len(decoys))
	for _, t := range decoys {
		if !t.Active && !used[t.ID] {
			continue
		}
		out.Decoys = append(out.Decoys, HomeDecoy{
			Kind: decoyKind(t.PluginID),
			Host: escapeUntrustedField(firstNonEmpty(t.Host, t.TargetID), 64),
			Used: used[t.ID],
			Hits: hits[t.ID],
		})
	}
	sort.SliceStable(out.Decoys, func(i, j int) bool {
		a, b := out.Decoys[i], out.Decoys[j]
		if a.Used != b.Used {
			return a.Used
		}
		return a.Host < b.Host
	})
	return used
}
