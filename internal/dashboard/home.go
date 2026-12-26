package dashboard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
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
	Requested bool      // the audit from Request has not ended
	Last      time.Time // when the last audit that ended began
}

// HomeResponse is returned by GET /api/v1/home. It carries everything the Web Console pages draw.
// It holds data and copy keys only: the browser writes the sentences in the chosen language.
type HomeResponse struct {
	GeneratedAt string                  `json:"generated_at"`
	Interactive bool                    `json:"interactive"`
	Identity    string                  `json:"identity"` // the name under which this page approves actions
	Audit       string                  `json:"audit"`    // why there are no results; empty after an audit
	Audits      *HomeAudits             `json:"audits"`   // null when this process has nothing to audit
	Locked      bool                    `json:"locked"`   // the terminal of this process asks for the passphrase of the vault
	Sample      bool                    `json:"sample"`   // the servers are those of kyuu demo
	Setup       *ServerSetup            `json:"setup"`    // null where this page cannot connect a server
	Commands    HomeCommands            `json:"commands"`
	Intrusions  []HomeIntrusion         `json:"intrusions"`
	Incidents   []HomeIncident          `json:"incidents"`
	Alerts      []HomeAlert             `json:"alerts"`
	Fixed       int                     `json:"fixed"` // problems that an audit found and a later one did not
	Servers     []HomeServer            `json:"servers"`
	Checked     int                     `json:"checked"` // servers that the last audit read
	Missed      []HomeMiss              `json:"missed"`
	Sites       []string                `json:"sites"`
	Score       *int                    `json:"score"`
	Laws        []*int                  `json:"laws"`
	Hours       []int                   `json:"hours"`
	Days        []int                   `json:"days"`
	Probes      int                     `json:"probes"`
	Sources     []HomeSource            `json:"sources"`
	Events      []HomeEvent             `json:"events"`
	Decoys      []HomeDecoy             `json:"decoys"`
	Blocking    HomeBlocking            `json:"blocking"`
	Actions     []EnforcementActionView `json:"actions"`
	Abuse       *HomeAbuse              `json:"abuse,omitempty"` // missing when this process prepares no reports
	Record      *HomeRecord             `json:"record"`          // null for sample data and before the vault is open
	Engine      string                  `json:"engine"`
	Engines     []ChatEngine            `json:"engines"`
	TakesKey    bool                    `json:"takes_key,omitempty"` // this page may enter an API key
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
	Last    string `json:"last"`    // when the last one that ended began; it did not read what an alert with an older Seen is about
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
	OS     string     `json:"os,omitempty"`
	Open   []HomePort `json:"open"`
	Inside []HomePort `json:"inside"`
	Apps   []string   `json:"apps"`
	Why    string     `json:"why,omitempty"`
	Unread []string   `json:"unread"`
	Setup  bool       `json:"setup,omitempty"`
	Sync   bool       `json:"sync,omitempty"`
}

// HomeSource counts the last 24 hours of probes from one country.
type HomeSource struct {
	Country string `json:"cc"`
	Count   int    `json:"n"`
}

// HomeEvent is one recent decoy event.
type HomeEvent struct {
	At      string `json:"at"`
	Kind    string `json:"kind"` // "intrusion" | "probe"
	Decoy   string `json:"n"`
	IP      string `json:"ip"`
	Country string `json:"cc"`
	Path    string `json:"path"`
}

// HomeDecoy is one deployed decoy.
type HomeDecoy struct {
	Kind string `json:"n"` // "dEnv" | "dDoc" | "dWeb" | "dKey"
	Host string `json:"host"`
	Used bool   `json:"used"`
	Hits int    `json:"hits"`
}

func (s *Server) handleAPIHome(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api/v1/home" {
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	s.writeHome(w, r, http.StatusOK)
}

func (s *Server) writeHome(w http.ResponseWriter, r *http.Request, status int) {
	home, err := s.buildHome(r.Context(), requestAuditActor(r))
	if err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, s.bundle.msg(KeyErrorLoadFailed))
		return
	}
	if s.chatEnabled() && s.cfg.Servers != nil && onThisComputer(r) {
		setup := s.cfg.Servers.ServerSetup()
		home.Setup = &setup
	}
	home.TakesKey = s.takesAPIKey(r) && slices.ContainsFunc(home.Engines, func(e ChatEngine) bool { return e.ID == "api" })
	s.writeJSON(w, status, home)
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
	alerts := s.homeAlerts(findings)
	audit := ""
	switch {
	case audits.First && !slices.ContainsFunc(findings, func(f core.Finding) bool { return !f.Live() }):
		audit = AuditRunning
		facts, cov = nil, core.Coverage{}
	case !cov.Audited:
		audit = AuditNone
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
	events, err := s.cfg.Store.ListTrapEvents(ctx, store.TrapEventFilter{ExcludeSelfTest: true})
	if err != nil {
		return HomeResponse{}, err
	}
	topo, err := s.topologyOf(ctx, facts, findings, topology.FilterOptions{})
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
		Checked:  core.HostsRead(facts),
		Missed:   []HomeMiss{},
		Actions:  defense.RecentActions,
		Blocking: defense.Blocking,
		Engine:   "rules",
		Engines:  []ChatEngine{},
	}
	if s.cfg.Audits != nil {
		out.Audits = &HomeAudits{Running: audits.Requested, Last: formatTimestampUTC(audits.Last, time.Time{})}
	}

	zt := s.buildZeroTrustView(facts, findings, now)
	if zt.HasScore {
		score := zt.Score
		out.Score = &score
	}
	out.Laws = make([]*int, 0, len(zt.Laws))
	for _, law := range zt.Laws {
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
	s.fillDecoyActivity(&out, decoys, events, verified, steps, now)
	out.Servers, out.Sites = homeServers(topo.Graph, out.Alerts)
	out.addMissed(cov, facts)
	out.Abuse, err = s.homeAbuse(ctx)
	return out, err
}

func (s *Server) command(args ...string) string {
	if s.cfg.Command == nil {
		return "kyuu " + strings.Join(args, " ")
	}
	return s.cfg.Command(args...)
}

func urgencyOf(sev core.RiskLevel) string {
	switch sev {
	case core.RiskIntrusion, core.RiskCritical:
		return "now"
	case core.RiskHigh:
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

func (s *Server) homeAlerts(findings []core.Finding) []HomeAlert {
	active := make([]core.Finding, 0, len(findings))
	for _, f := range findings {
		if f.Status.IsSuppressed() || f.Status == core.StatusFixed {
			continue
		}
		switch f.Severity {
		case core.RiskPass, core.RiskNA, core.RiskRecon:
			continue
		}
		active = append(active, f)
	}
	out := make([]HomeAlert, 0, len(active))
	for _, f := range core.RankFindings(active) {
		v := s.buildFindingView(f)
		commands := v.Commands
		if commands == nil {
			commands = []string{}
		}
		out = append(out, HomeAlert{
			ID:       v.ShortID,
			Urgency:  urgencyOf(v.Severity),
			Host:     v.AssetLabel,
			Rule:     v.RuleID,
			Vars:     alertVars(f, v),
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
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return urgencyRank(out[i].Urgency) < urgencyRank(out[j].Urgency) })
	return out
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

// alertVars picks the names a plain-language alert title may mention.
func alertVars(f core.Finding, v FindingView) map[string]string {
	ev := v.Evidence
	first := func(keys ...string) string {
		for _, k := range keys {
			switch val := ev[k].(type) {
			case string:
				if strings.TrimSpace(val) != "" {
					return val
				}
			case float64:
				return strconv.FormatInt(int64(val), 10)
			case int:
				return strconv.Itoa(val)
			}
		}
		return ""
	}
	vars := make(map[string]string)
	put := func(key, val string) {
		if val = escapeUntrustedField(val, 60); val != "" {
			vars[key] = val
		}
	}
	if f.Live() {
		put("ip", first("client"))
		put("f", first("file"))
		put("n", first("requests_per_minute", "clients", "count"))
		return vars
	}
	put("u", firstNonEmpty(first("username", "principal", "user", "account"), f.Asset.Name))
	if v.Vuln != nil && v.Vuln.Package != "" {
		name := v.Vuln.Package
		if svc, ok := core.ServiceNamed(name); ok {
			name = svc.Display
		}
		put("p", name)
		put("v", v.Vuln.FixedVersion)
	} else {
		put("p", firstNonEmpty(
			serviceName(first("service"), first("process"), first("package"), portOf(first("port"))),
			first("container", "workload", "package", "tool", "parent_comm", "process_name", "comm"), f.Asset.Name))
	}
	put("port", first("port"))
	kind := exposureKind(ev)
	if v.Vuln != nil && f.IsKEV() && (!f.Reachability.IsPublic() || f.Vuln.Local || ev["loaded_by"] != nil) {
		kind = "used" // strangers are not known to reach it
	}
	put("kind", kind)
	if file := first("location", "path", "compose_path", "manifest_path", "file"); file != "" {
		put("f", path.Base(strings.ReplaceAll(file, `\`, "/")))
	} else if f.Asset.Location != "" {
		put("f", path.Base(strings.ReplaceAll(f.Asset.Location, `\`, "/")))
	}
	put("n", strconv.Itoa(max(1, listLen(ev["containers"]), listLen(ev["privileged_containers"]), listLen(ev["docker_sock_containers"]))))
	return vars
}

func listLen(v any) int {
	switch list := v.(type) {
	case []any:
		return len(list)
	case []string:
		return len(list)
	default:
		return 0
	}
}

func portOf(raw string) int {
	n, _ := strconv.Atoi(raw)
	return n
}

// localNames are the copy keys of products whose Chinese name differs.
var localNames = map[string]string{"bt-panel": "p:bt", "qinglong": "p:qinglong", "safeline": "p:safeline", "xunlei": "p:xunlei"}

// serviceName names a port. A "p:" prefix is a copy key the browser translates; anything else is a product name.
func serviceName(service, process, pkg string, port int) string {
	for _, raw := range []string{service, process, pkg} {
		switch svc, ok := core.ServiceNamed(raw); {
		case !ok:
		case svc.Kind == core.ServiceSSH:
			return "p:ssh"
		case svc.Kind == core.ServiceWeb:
			return "p:web"
		case localNames[svc.Slug] != "":
			return localNames[svc.Slug]
		default:
			return svc.Display
		}
	}
	id := strings.ToLower(strings.TrimSpace(service + " " + process))
	switch {
	case port == 22 || strings.Contains(id, "ssh"):
		return "p:ssh"
	case port == 80 || port == 443 || strings.Contains(id, "haproxy") || strings.Contains(id, "envoy"):
		return "p:web"
	case port == 3389:
		return "p:rdp"
	case port == 445 || port == 139:
		return "p:share"
	case port == 5985 || port == 5986:
		return "p:winrm"
	case port == 25 || port == 465 || port == 587:
		return "p:mail"
	case port == 53:
		return "p:dns"
	case process == "docker-proxy" || process == "rootlesskit":
		return firstNonEmpty(service, "Docker")
	case core.ContainerProcess(process):
		return firstNonEmpty(service, "Podman")
	}
	return firstNonEmpty(service, process)
}

// exposureKind says what strangers reach, for the title of the alert: the kind of the service, "_open" added when it asks
// for no login, or "guess" when only the number of the port speaks for the service.
func exposureKind(ev map[string]any) string {
	if guess, _ := ev["service_guess"].(bool); guess {
		return "guess"
	}
	kind, _ := ev["service_kind"].(string)
	if asks, known := ev["auth_enabled"].(bool); known && !asks && kind != "" {
		kind += "_open"
	}
	return kind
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
			Name:  escapeUntrustedField(serviceName(n.Metadata["service"], n.Metadata["process"], n.Metadata["ai_service"], n.Port), 40),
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
	sites := make([]string, 0, len(siteSet))
	for site := range siteSet {
		if site != "" {
			sites = append(sites, site)
		}
	}
	sort.Strings(sites)
	return servers, sites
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

func decoyKind(pluginID string) string {
	switch strings.TrimPrefix(pluginID, "trap.") {
	case strings.TrimPrefix(traps.PluginIDFakeOpsDoc, "trap."):
		return "dDoc"
	case strings.TrimPrefix(traps.PluginIDProxyRoute, "trap."):
		return "dWeb"
	case strings.TrimPrefix(traps.PluginIDAWSCanary, "trap."):
		return "dKey"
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

func (s *Server) fillDecoyActivity(out *HomeResponse, decoys []core.IssuedTrap, events []core.TrapTriggerEvent, verified map[string]bool, steps map[string]IntrusionProgress, now time.Time) {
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

	attacks := make(map[string]*incident.Attack) // by intrusion ID
	probes := make(map[string]int)               // by address
	seen := make(map[string]int)
	blocked := make(map[[2]string]bool) // target ID and address
	for _, a := range out.Actions {
		if a.Status == string(core.EnforcementActive) {
			for _, source := range a.listed {
				blocked[[2]string{a.TargetID, source}] = true
			}
		}
	}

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
		at := ev.TriggeredAt.UTC().Format(time.RFC3339)
		if trap.ID != "" {
			hits[trap.ID]++
		}

		view := HomeEvent{At: at, Kind: "probe", Decoy: decoyKind(trap.PluginID), IP: escapeUntrustedField(ev.SourceIP, 64), Country: cc, Path: escapeUntrustedField(core.DefangURL(firstNonEmpty(ev.RoutePath, "/")), 80)}
		if intrusion {
			used[trap.ID] = true
			view.Kind = "intrusion"
			view.Path = escapeUntrustedField(core.DefangURL(trap.Location), 120)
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
			if i, ok := seen[id]; ok {
				out.Intrusions[i].Count++
			} else {
				seen[id] = len(out.Intrusions)
				done := steps[id].Steps(ev.TriggeredAt)
				// Step 2 blocks the address on this host, or at the edge when the host has no write channel.
				done[1] = done[1] || blocked[[2]string{firstNonEmpty(trap.TargetID, host), ip}] || blocked[[2]string{"edge", ip}]
				out.Intrusions = append(out.Intrusions, HomeIntrusion{
					ID:      id,
					Count:   1,
					Host:    host,
					IP:      ip,
					Country: cc,
					At:      at,
					Decoy:   decoyKind(trap.PluginID),
					File:    escapeUntrustedField(path.Base(strings.ReplaceAll(trap.Location, `\`, "/")), 80),
					Steps:   done,
				})
			}
		} else {
			probes[view.IP]++
			age := now.Sub(ev.TriggeredAt)
			if h := int(age / time.Hour); h < 24 {
				out.Hours[23-h]++
				out.Probes++
				countries[cc]++
			}
			if d := int(age / (24 * time.Hour)); d < 7 {
				out.Days[6-d]++
			}
		}
		if len(out.Events) < maxHomeEvents {
			out.Events = append(out.Events, view)
		}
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
}
