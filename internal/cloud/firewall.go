package cloud

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
)

// openRule is a rule of a cloud firewall that lets everybody in, with all it takes to delete it and to put it back.
type openRule struct {
	Protocol string   `json:"protocol"`
	From     int      `json:"from_port"`
	To       int      `json:"to_port"`
	Sources  []string `json:"sources"`          // everybody, and whoever else the rule lets in, as the provider's program names them
	Ports    string   `json:"ports,omitempty"`  // as the provider writes them
	Number   int      `json:"number,omitempty"` // of the rule, at Vultr
	About    string   `json:"description,omitempty"`
	Allowed  []string `json:"allowed,omitempty"` // all that the rule lets in, at Google Cloud

	// Login is the service that people manage the server with, when the port is one of these.
	Login string `json:"login_service,omitempty"`
	// Tunnels are the commands that log in without this rule, one for each server that answers there. It is empty when
	// one of them has none.
	Tunnels []string `json:"tunnel_logins,omitempty"`
	// Moves are the addresses under which kyuu logs in, and the ones it can use instead.
	Moves   [][2]string `json:"kyuu_logins,omitempty"`
	Clients []string    `json:"clients,omitempty"`
	// OverSSH is the command that brings the port to the computer of the owner, and OverSSHAt its address there.
	OverSSH   string `json:"over_ssh,omitempty"`
	OverSSHAt string `json:"over_ssh_at,omitempty"`
}

func (r openRule) single() bool { return r.From == r.To }

func (r openRule) covers(port int) bool { return r.From <= port && port <= r.To }

// all reports whether the rule leaves nothing for the firewall to do.
func (r openRule) all() bool { return r.From <= 1 && r.To >= 65535 }

func (r openRule) label() string {
	switch {
	case r.all():
		return "0-65535"
	case r.single():
		return strconv.Itoa(r.From)
	}
	return fmt.Sprintf("%d-%d", r.From, r.To)
}

// server is a machine behind a cloud firewall.
type server struct {
	name string
	host *remediation.Host // nil when the audit did not read it
	open []zerotrust.OpenPort
}

// openFirewall is a cloud firewall that lets everybody in somewhere.
type openFirewall struct {
	target, provider, account, region, id, name string

	attached []string
	servers  []server
	rules    []openRule
	cidrs    []string
}

func (fw openFirewall) unread() []string {
	var names []string
	for _, s := range fw.servers {
		if s.host == nil {
			names = append(names, s.name)
		}
	}
	return names
}

// read reports whether the audit saw every machine behind the firewall.
func (fw openFirewall) read() bool { return len(fw.servers) > 0 && len(fw.unread()) == 0 }

// opening is a port that a rule opens to everybody, and what is known about the program there.
type opening struct {
	port int
	name string
	risk core.RiskLevel
	// login is the name of the service when people manage the server with it, guess is true when all that is known is the
	// number of a port that many programs use.
	login string
	guess bool
}

// portServices holds the TCP ports of the services that are for their owner. The first map has the ports that speak for
// one service, the second those that many programs use.
var portServices = sync.OnceValues(func() (map[int]core.Service, map[int]bool) {
	ports, common := map[int]core.Service{}, map[int]bool{}
	for _, s := range core.Services {
		for _, p := range s.Ports {
			svc, _, ok := core.FindService(core.Listener{Proto: "tcp", Port: p})
			switch {
			case ok && (svc.Kind == core.ServiceSSH || svc.ForOwner("tcp", p, p)):
				ports[p] = svc
			case p != 80 && p != 443 && s.ForOwner("tcp", p, p):
				common[p] = true
			}
		}
	}
	return ports, common
})

// loginServices are how people get in to manage a server, by slug.
var loginServices = map[string]string{"ssh": "SSH", "xrdp": "RDP", "rdp": "RDP", "winrm": "WinRM", "vnc": "VNC"}

// openings returns what a rule opens. A machine that the audit read tells for itself what answers there. For the others
// the number of the port has to do.
func (fw openFirewall) openings(r openRule) []opening {
	ports, common := portServices()
	var out []opening
	add := func(o opening) {
		if !slices.ContainsFunc(out, func(have opening) bool { return have.port == o.port && have.name == o.name }) {
			out = append(out, o)
		}
	}
	for _, s := range fw.servers {
		if s.host == nil {
			continue
		}
		for _, p := range s.open {
			if !r.covers(p.Port) {
				continue
			}
			o := opening{port: p.Port, name: p.Service.Display, login: loginServices[p.Service.Slug]}
			switch {
			case p.Service.Kind == core.ServiceSSH:
				o.risk = core.RiskMedium
				if s.host.SSHD != nil && !s.host.SSHD.AcceptsPasswords() {
					o.risk = core.RiskLow // only the holder of a key gets in
				}
			case p.ForOwner:
				o.risk = p.Service.Risk(p.AsksLogin, false)
			case p.Program == "" && common[p.Port]:
				o.guess = true
			default:
				continue
			}
			add(o)
		}
	}
	if !fw.read() {
		for _, p := range slices.Sorted(maps.Keys(ports)) {
			if svc := ports[p]; r.covers(p) {
				o := opening{port: p, name: svc.Display, login: loginServices[svc.Slug], risk: core.RiskMedium}
				if svc.Kind != core.ServiceSSH {
					o.risk = svc.Risk(svc.AsksLogin(""), false)
				}
				add(o)
			}
		}
		for _, p := range slices.Sorted(maps.Keys(common)) {
			if r.covers(p) {
				add(opening{port: p, guess: true})
			}
		}
	}
	slices.SortStableFunc(out, func(a, b opening) int { return cmp.Compare(a.port, b.port) })
	return out
}

// complete adds what the machines behind the firewall say about a rule: who uses the port, and how people get in
// without it.
func (fw openFirewall) complete(r openRule, found []opening) openRule {
	if !r.single() {
		return r
	}
	for _, o := range found {
		r.Login = cmp.Or(r.Login, o.login)
	}
	tunnels := fw.read()
	for _, s := range fw.servers {
		if s.host == nil || !slices.ContainsFunc(s.open, func(p zerotrust.OpenPort) bool { return p.Port == r.From }) {
			continue
		}
		if r.Login == "" {
			r.Clients = mergeUniqueStrings(r.Clients, s.host.Strangers(r.From))
			if r.OverSSH == "" {
				r.OverSSH, r.OverSSHAt = s.host.OverSSH(r.From)
			}
			continue
		}
		command, address, ok := s.host.TunnelLogin(r.From)
		if tunnels = tunnels && ok; !tunnels {
			continue
		}
		if r.Login != loginServices["ssh"] {
			r.Tunnels = append(r.Tunnels, address)
			continue
		}
		r.Tunnels = append(r.Tunnels, command)
		if old := cmp.Or(s.host.Address, s.host.Login); old != address {
			r.Moves = append(r.Moves, [2]string{old, address})
		}
	}
	if !tunnels {
		r.Tunnels, r.Moves = nil, nil
	}
	return r
}

// openFirewalls returns the cloud firewalls with a rule that lets everybody in over TCP.
func openFirewalls(eval core.EvalContext) []openFirewall {
	facts := eval.FactsOfKind(FactKindCloudFirewallRule)
	if len(facts) == 0 {
		return nil
	}
	machines := machinesByAddress(eval)
	byKey := map[string]*openFirewall{}
	seen := map[string]bool{}
	for _, f := range facts {
		cidr := strings.TrimSpace(strVal(f.Data, "cidr"))
		if world, _ := boolVal(f.Data, "open_to_world"); !world && !IsWorldOpenCIDR(cidr) {
			continue
		}
		if unattached, _ := boolVal(f.Data, "unattached"); unattached {
			continue // it guards nothing
		}
		if overruled, _ := boolVal(f.Data, "overruled"); overruled {
			continue // another rule denies the same
		}
		switch strings.ToLower(strings.TrimSpace(strVal(f.Data, "direction"))) {
		case "inbound", "in", "ingress":
		default:
			continue
		}
		switch strings.ToLower(strings.TrimSpace(strVal(f.Data, "action"))) {
		case "", "allow", "accept":
		default:
			continue
		}
		proto := normalizeSimpleProto(strVal(f.Data, "protocol"))
		if proto != "tcp" && proto != "all" {
			continue
		}

		provider := strings.ToLower(strings.TrimSpace(strVal(f.Data, "provider")))
		account, id := strings.TrimSpace(strVal(f.Data, "account_id")), strings.TrimSpace(strVal(f.Data, "firewall_id"))
		key := provider + "|" + account + "|" + id
		fw := byKey[key]
		if fw == nil {
			fw = &openFirewall{
				target: f.TargetID, provider: provider, account: account, region: strVal(f.Data, "region"), id: id,
				name: cmp.Or(strings.TrimSpace(strVal(f.Data, "firewall_name")), id),
			}
			byKey[key] = fw
		}
		fw.cidrs = mergeUniqueStrings(fw.cidrs, []string{cidr})
		fw.attached = mergeUniqueStrings(fw.attached, strSliceVal(f.Data, "attached_targets"))

		r := openRule{
			Protocol: proto, To: 65535, Sources: strSliceVal(f.Data, "rule_sources"), Ports: strVal(f.Data, "rule_ports"),
			About: strVal(f.Data, "rule_description"), Allowed: strSliceVal(f.Data, "rule_allowed"),
		}
		r.Number, _ = intVal(f.Data, "rule_number")
		if from, ok := intVal(f.Data, "from_port"); ok {
			if to, ok := intVal(f.Data, "to_port"); ok {
				r.From, r.To = from, to
			}
		}
		r.Ports = cmp.Or(r.Ports, r.label())
		if len(r.Sources) == 0 {
			r.Sources = []string{cidr}
		}
		// A rule for everybody over IPv4 and IPv6 comes as two facts.
		if one := fmt.Sprint(key, r); !seen[one] {
			seen[one] = true
			fw.rules = append(fw.rules, r)
		}
	}
	var out []openFirewall
	for _, key := range slices.Sorted(maps.Keys(byKey)) {
		fw := byKey[key]
		for _, a := range fw.attached {
			fw.servers = append(fw.servers, machines.behind(eval, fw.provider, fw.account, a))
		}
		out = append(out, *fw)
	}
	return out
}

// machines holds the audited hosts by the addresses they are known under.
type machines struct {
	hosts map[string]*remediation.Host
	open  map[string][]zerotrust.OpenPort
	at    map[string]string // target by address
}

func machinesByAddress(eval core.EvalContext) machines {
	m := machines{hosts: remediation.Hosts(eval.Facts), open: zerotrust.OpenPorts(eval), at: map[string]string{}}
	know := func(target string, addresses ...string) {
		for _, a := range addresses {
			// An interface has its address with a name in front and a prefix behind.
			if fields := strings.Fields(a); len(fields) > 0 {
				a, _, _ = strings.Cut(fields[len(fields)-1], "/")
				m.at[a] = target
			}
		}
	}
	for target, h := range m.hosts {
		if len(h.Sockets) == 0 {
			continue // nothing says what answers there
		}
		know(target, h.Address)
		for _, f := range eval.TargetFacts(target, "host.meta") {
			know(target, strVal(f.Data, "public_ip"))
		}
		for _, f := range eval.TargetFacts(target, "host.network") {
			know(target, strSliceVal(f.Data, "addresses")...)
		}
		for _, f := range eval.TargetFacts(target, "external.exposure") {
			know(target, strVal(f.Data, "public_ip"))
		}
	}
	return m
}

// behind returns the machine that the provider calls attached. Providers name it by its ID or by its name.
func (m machines) behind(eval core.EvalContext, provider, account, attached string) server {
	s := server{name: attached}
	for _, f := range eval.FactsOfKind(FactKindCloudPublicIP) {
		if strVal(f.Data, "provider") != provider || strVal(f.Data, "account_id") != account {
			continue
		}
		id, name, to := strVal(f.Data, "resource_id"), strVal(f.Data, "resource_name"), strVal(f.Data, "attached_to")
		if attached != id && attached != name && attached != to {
			continue
		}
		s.name = cmp.Or(name, attached)
		if target := m.at[strVal(f.Data, "public_ip")]; target != "" {
			return server{name: target, host: m.hosts[target], open: m.open[target]}
		}
	}
	return s
}

// evaluateUnrestrictedCloudMgmtPorts reports firewalls that let everybody reach a login or a service for its owner.
func evaluateUnrestrictedCloudMgmtPorts(eval core.EvalContext) ([]core.Finding, error) {
	var findings []core.Finding
	for _, fw := range openFirewalls(eval) {
		if f, ok := fw.finding(eval, false); ok {
			findings = append(findings, f)
		}
	}
	return findings, nil
}

// evaluateOpenCloudPorts reports firewalls that let everybody reach a port on which a service for its owner may answer,
// when nothing tells what does.
func evaluateOpenCloudPorts(eval core.EvalContext) ([]core.Finding, error) {
	var findings []core.Finding
	for _, fw := range openFirewalls(eval) {
		if f, ok := fw.finding(eval, true); ok {
			findings = append(findings, f)
		}
	}
	return findings, nil
}

// finding reports the rules of a firewall that open a login or a port for the owner of a service, or with guess those
// of which only the numbers are known. A rule that does both is reported once, for the first.
func (fw openFirewall) finding(eval core.EvalContext, guess bool) (core.Finding, bool) {
	var ports []int
	var services, labels []string
	var rules []openRule
	risk, all := core.RiskLow, false
	for _, r := range fw.rules {
		found := fw.openings(r)
		known := slices.DeleteFunc(slices.Clone(found), func(o opening) bool { return o.guess })
		if guess {
			if len(known) > 0 {
				continue
			}
		} else {
			found = known
		}
		if len(found) == 0 {
			continue
		}
		rules = append(rules, fw.complete(r, found))
		labels = mergeUniqueStrings(labels, []string{r.label()})
		all = all || r.all()
		if r.all() && !fw.read() {
			risk = core.RiskCritical
		}
		for _, o := range found {
			if !slices.Contains(ports, o.port) {
				ports = append(ports, o.port)
			}
			if o.name != "" {
				services = mergeUniqueStrings(services, []string{fmt.Sprintf("%s (%d)", o.name, o.port)})
			}
			if o.risk.Weight() > risk.Weight() {
				risk = o.risk
			}
		}
	}
	if len(rules) == 0 {
		return core.Finding{}, false
	}
	slices.Sort(ports)

	summary := formatPortListSummary(ports, all)
	if guess {
		summary = "TCP " + strings.Join(labels, ",")
	}
	provider := strings.ToUpper(fw.provider)
	f := core.Finding{
		RuleID: RuleCloudSGUnrestrictedMgmtPort, Module: ModuleCloudZeroTrust, Severity: risk, Impact: core.ImpactServiceCompromise,
		Title: fmt.Sprintf("%s firewall %s open to %s (%s)", provider, fw.name, fw.cidrs[0], summary),
		Asset: core.Asset{
			Type: "cloud_firewall", ID: fmt.Sprintf("%s:%s:firewall:%s", fw.provider, fw.account, fw.id), Name: fw.name, Host: fw.target,
			Location: fmt.Sprintf("%s/%s/%s", fw.provider, fw.account, fw.id), Scope: core.AssetScopeHost,
		},
		Reachability: core.Reachability{Level: core.ReachPublicInferred, Sources: []string{"cloud_firewall"}},
		Remediation:  core.RemediationPlan{TemplateID: TemplateCloudRestrictSGIngress},
		Explanation:  fmt.Sprintf("%s firewall %s (%s) lets %s in on %s.", provider, fw.name, fw.id, strings.Join(fw.cidrs, " and "), summary),
		Status:       core.StatusNew, FirstSeenAt: evalNow(eval), LastSeenAt: evalNow(eval),
	}
	if len(f.Title) > 72 {
		f.Title = fmt.Sprintf("%s firewall %s open (%s)", provider, fw.id, summary)
	}
	if risk == core.RiskCritical {
		f.Impact = core.ImpactDataExposure
	}
	ev := map[string]any{
		"zt_law": string(core.LawZT02), "provider": fw.provider, "account_id": fw.account, "region": fw.region,
		"firewall_id": fw.id, "firewall_name": fw.name, "cidrs": fw.cidrs, "exposed_ports": ports, "exposed_services": services,
		"all_ports": all, "attached_targets": fw.attached, "open_rules": rules, "unread_servers": fw.unread(),
	}
	if guess {
		delete(ev, "zt_law")
		delete(ev, "exposed_services")
		ev["port"] = strings.Join(labels, ", ")
		f.RuleID, f.Severity = RuleCloudSGOpenPort, core.RiskLow
		f.Title = fmt.Sprintf("%s firewall %s lets everybody in on %s", provider, fw.name, summary)
		if len(f.Title) > 72 {
			f.Title = fmt.Sprintf("%s firewall lets everybody in on %s", provider, summary)
		}
	}
	if fw.read() {
		var answering []int
		for _, s := range fw.servers {
			for _, p := range s.open {
				if !slices.Contains(answering, p.Port) {
					answering = append(answering, p.Port)
				}
			}
		}
		slices.Sort(answering)
		ev["answering_ports"] = answering
	}
	f.SetEvidence(ev)
	f.EnsureFingerprint(fw.provider + "|" + fw.account + "|" + fw.id + ":" + summary)
	return f, true
}

func formatPortListSummary(ports []int, allPorts bool) string {
	if len(ports) == 0 || allPorts && len(ports) > 4 {
		return "all ports"
	}
	strs := make([]string, 0, len(ports))
	for _, p := range ports {
		strs = append(strs, strconv.Itoa(p))
	}
	if allPorts {
		return "all ports incl. " + strings.Join(strs, ",")
	}
	if len(strs) > 6 {
		return fmt.Sprintf("TCP %s and %d more", strings.Join(strs[:5], ","), len(strs)-5)
	}
	return "TCP " + strings.Join(strs, ",")
}

// cloudProvider is how people change something at a provider: with its program, or on a page of its website.
type cloudProvider struct {
	name    string
	program string // the program of the provider
	shell   string // a terminal in the browser that has the program and is signed in
	page    string // where the rules of its firewalls are
	// revoke returns the commands that delete some rules, and those that put them back.
	revoke func(fw core.Finding, rules []openRule) (do, undo []string)
}

var cloudProviders = map[string]cloudProvider{
	"aws":          {"AWS", "aws", "AWS CloudShell", "VPC → Security groups", revokeAWS},
	"gcp":          {"Google Cloud", "gcloud", "Google Cloud Shell", "VPC network → Firewall policies", revokeGoogle},
	"hetzner":      {"Hetzner Cloud", "hcloud", "", "Firewalls", revokeHetzner},
	"digitalocean": {"DigitalOcean", "doctl", "", "Networking → Firewalls", revokeDigitalOcean},
	"vultr":        {"Vultr", "vultr-cli", "", "Network → Firewall Groups", revokeVultr},

	"github":           {name: "GitHub", program: "gh"},
	"gitlab":           {name: "GitLab", program: "glab"},
	"google_workspace": {name: "Google Workspace"},
	"entra_id":         {name: "Microsoft Entra ID"},
	"okta":             {name: "Okta"},
}

func providerNamed(name string) cloudProvider {
	if p, ok := cloudProviders[name]; ok {
		return p
	}
	return cloudProvider{name: name}
}

// providerOf returns the provider of a finding.
func providerOf(f core.Finding) cloudProvider { return providerNamed(strVal(f.Evidence, "provider")) }

func providerName(f core.Finding) string { return providerOf(f).name }

// where returns the note that says where to run the commands of a plan. page is the place that does the same.
func (p cloudProvider) where(page string) core.PlanNote {
	if p.shell == "" {
		return remediation.Note("signed_in_program", "program", p.program, "page", page)
	}
	return remediation.Note("cloud_shell", "shell", p.shell)
}

// decode reads a value of the evidence, which is JSON when the finding comes from the store.
func decode[T any](value any) (out T) {
	raw, err := json.Marshal(value)
	if err == nil {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

// writeCloseCloudPort deletes the rules that let everybody in on one port each. A rule for many ports stays, and so does
// the one through which people log in, unless they can do without it: then the note says what to do first.
func writeCloseCloudPort(f core.Finding) core.RemediationPlan {
	p := providerOf(f)
	name := strVal(f.Evidence, "firewall_name")
	page := name
	if p.page != "" {
		page = p.page + " → " + name
	}
	unread := strings.Join(strSliceVal(f.Evidence, "unread_servers"), ", ")
	plan := core.RemediationPlan{Variant: strVal(f.Evidence, "provider")}
	add := func(n core.PlanNote) {
		if !slices.ContainsFunc(plan.Before, func(have core.PlanNote) bool { return have.Text == n.Text }) {
			plan.Before = append(plan.Before, n)
		}
	}
	rules := decode[[]openRule](f.Evidence["open_rules"])
	if f.RuleID == RuleCloudSGOpenPort {
		add(remediation.Note("cloud_port_look", "port", strVal(f.Evidence, "port"), "page", page))
		if unread != "" {
			add(remediation.Note("cloud_servers_unread", "servers", unread))
		}
		return plan
	}

	var closing []openRule
	var ports []string
	for _, r := range rules {
		switch {
		case !r.single():
			add(remediation.Note("cloud_rule_wide", "ports", r.label(), "page", page))
			if answering := decode[[]int](f.Evidence["answering_ports"]); len(answering) > 0 {
				add(remediation.Note("cloud_answering", "ports", remediation.PortList(answering)))
			}
		case r.Login != "" && len(r.Tunnels) == 0:
			add(remediation.Note("cloud_login_stays", "service", r.Login, "port", r.label(), "page", page))
		case p.revoke == nil:
			add(remediation.Note("cloud_by_hand", "ports", r.label(), "page", page))
		default:
			closing, ports = append(closing, r), mergeUniqueStrings(ports, []string{r.label()})
		}
	}
	if len(closing) == 0 {
		return plan
	}
	do, undo := p.revoke(f, closing)
	if len(do) == 0 {
		add(remediation.Note("cloud_by_hand", "ports", strings.Join(ports, ", "), "page", page))
		return plan
	}
	for _, r := range closing {
		for _, login := range r.Tunnels {
			add(remediation.Note("login_over_tunnel", "login", login))
		}
		if len(r.Clients) > 0 {
			add(remediation.Note("clients_cut_off", "port", r.label(), "clients", strings.Join(r.Clients, ", ")))
		}
		for _, m := range r.Moves {
			plan.After = append(plan.After, remediation.Note("kyuu_over_tunnel", "old", m[0], "new", m[1]))
		}
		if r.OverSSH != "" && !slices.ContainsFunc(plan.After, func(n core.PlanNote) bool { return n.Args["command"] == r.OverSSH }) {
			plan.After = append(plan.After, remediation.Note("over_ssh", "port", r.label(), "address", r.OverSSHAt, "command", r.OverSSH))
		}
	}
	if unread != "" {
		add(remediation.Note("cloud_users_unread", "ports", strings.Join(ports, ", "), "servers", unread))
	}
	add(p.where(page))
	plan.Commands = []string{remediation.Chain(do...)}
	plan.Undo = []string{remediation.Chain(undo...)}
	return plan
}

// awsPermission is a rule as aws takes it.
type awsPermission struct {
	Protocol string     `json:"IpProtocol"`
	From     int        `json:"FromPort"`
	To       int        `json:"ToPort"`
	V4       []awsRange `json:"IpRanges,omitempty"`
	V6       []awsRange `json:"Ipv6Ranges,omitempty"`
}

type awsRange struct {
	V4    string `json:"CidrIp,omitempty"`
	V6    string `json:"CidrIpv6,omitempty"`
	About string `json:"Description,omitempty"`
}

func revokeAWS(f core.Finding, rules []openRule) (do, undo []string) {
	command := func(verb string, described bool) string {
		var perms []awsPermission
		for _, r := range rules {
			p := awsPermission{Protocol: r.Protocol, From: r.From, To: r.To}
			about := ""
			if described {
				about = r.About
			}
			for _, cidr := range r.Sources {
				if strings.Contains(cidr, ":") {
					p.V6 = append(p.V6, awsRange{V6: cidr, About: about})
				} else {
					p.V4 = append(p.V4, awsRange{V4: cidr, About: about})
				}
			}
			perms = append(perms, p)
		}
		list, _ := json.Marshal(perms)
		// The answer lists every rule and would open in a pager.
		return fmt.Sprintf("aws ec2 %s-security-group-ingress --region %s --group-id %s --ip-permissions %s --query Return --output text",
			verb, remediation.Quote(strVal(f.Evidence, "region")), remediation.Quote(strVal(f.Evidence, "firewall_id")), remediation.Quote(string(list)))
	}
	return []string{command("revoke", false)}, []string{command("authorize", true)}
}

// revokeGoogle switches the rule off, or takes the ports out of it when it opens others as well. A rule with ports that
// stay cannot lose everybody and keep whoever else it names, so that one has no commands.
func revokeGoogle(f core.Finding, rules []openRule) (do, undo []string) {
	command := fmt.Sprintf("gcloud compute firewall-rules update %s --project=%s --quiet",
		remediation.Quote(strVal(f.Evidence, "firewall_name")), remediation.Quote(strVal(f.Evidence, "account_id")))
	all := rules[0].Allowed
	stay := slices.DeleteFunc(slices.Clone(all), func(allowed string) bool {
		return slices.ContainsFunc(rules, func(r openRule) bool { return allowed == "tcp:"+r.Ports })
	})
	others := slices.DeleteFunc(slices.Clone(rules[0].Sources), IsWorldOpenCIDR)
	switch {
	case len(all) == 0 || len(all) == len(stay) || len(others) > 0:
		return nil, nil
	case len(stay) == 0:
		return []string{command + " --disabled"}, []string{command + " --no-disabled"}
	}
	return []string{command + " --allow=" + strings.Join(stay, ",")}, []string{command + " --allow=" + strings.Join(all, ",")}
}

// narrow takes a rule away, and gives the others whom it lets in one of their own. A program that finds no such rule fails,
// so a second run adds nothing.
func narrow(r openRule, others []string, take string, command func(verb string, sources []string) string) (do, undo []string) {
	do, undo = []string{command(take, r.Sources)}, []string{command("add", r.Sources)}
	if len(others) > 0 {
		do, undo = append(do, command("add", others)), slices.Insert(undo, 0, command(take, others))
	}
	return do, undo
}

// revokeHetzner names all that a rule holds, as hcloud finds it by that.
func revokeHetzner(f core.Finding, rules []openRule) (do, undo []string) {
	for _, r := range rules {
		others := slices.DeleteFunc(slices.Clone(r.Sources), IsWorldOpenCIDR)
		take, back := narrow(r, others, "delete", func(verb string, sources []string) string {
			line := fmt.Sprintf("hcloud firewall %s-rule --direction in --protocol %s --port %s --source-ips %s", verb, r.Protocol, r.Ports, strings.Join(sources, ","))
			if r.About != "" {
				line += " --description " + remediation.Quote(r.About)
			}
			return line + " " + remediation.Quote(strVal(f.Evidence, "firewall_id"))
		})
		do, undo = append(do, take...), append(undo, back...)
	}
	return do, undo
}

func revokeDigitalOcean(f core.Finding, rules []openRule) (do, undo []string) {
	for _, r := range rules {
		others := slices.DeleteFunc(slices.Clone(r.Sources), func(s string) bool { return IsWorldOpenCIDR(strings.TrimPrefix(s, "address:")) })
		take, back := narrow(r, others, "remove", func(verb string, sources []string) string {
			rule := fmt.Sprintf("protocol:%s,ports:%s,%s", r.Protocol, r.Ports, strings.Join(sources, ","))
			return fmt.Sprintf("doctl compute firewall %s-rules %s --inbound-rules %s", verb, remediation.Quote(strVal(f.Evidence, "firewall_id")), remediation.Quote(rule))
		})
		do, undo = append(do, take...), append(undo, back...)
	}
	return do, undo
}

func revokeVultr(f core.Finding, rules []openRule) (do, undo []string) {
	group := remediation.Quote(strVal(f.Evidence, "firewall_id"))
	for _, r := range rules {
		if r.Number == 0 {
			return nil, nil
		}
		do = append(do, fmt.Sprintf("vultr-cli firewall rule delete %s %d", group, r.Number))
		version, subnet := "v4", "0.0.0.0"
		if strings.Contains(r.Sources[0], ":") {
			version, subnet = "v6", "::"
		}
		add := fmt.Sprintf("vultr-cli firewall rule create %s --ip-type=%s --protocol=%s --subnet=%s --size=0 --port=%s", group, version, r.Protocol, subnet, r.Ports)
		if r.About != "" {
			add += " --notes=" + remediation.Quote(r.About)
		}
		undo = append(undo, add)
	}
	return do, undo
}
