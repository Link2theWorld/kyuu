package remediation

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

/* ---------- Inside the private network ---------- */

// renderSegment keeps one machine of the private network away from a port: the one that KYUU tried it from, because its
// owner lists the port as none of its business. The others keep it. Programs that connect from time to time, and the
// clients of a published container port, are not among the connections that an audit sees.
func renderSegment(h *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	port := parseSafePort(stringFromEvidence(f.Evidence, "target_port"), 0)
	name, at := sanitizeParam(stringFromEvidence(f.Evidence, "source_node")), strconv.Itoa(port)
	source, _ := netip.ParseAddr(stringFromEvidence(f.Evidence, "source_address"))
	target, _ := netip.ParseAddr(stringFromEvidence(f.Evidence, "target_address"))
	stop := func(n core.PlanNote) core.RemediationPlan { return core.RemediationPlan{Before: []core.PlanNote{n}} }
	switch {
	case port == 0:
		return core.RemediationPlan{}
	case slices.Contains(h.sshPorts(), port):
		return stop(note("ssh_port", "port", at))
	case !source.IsValid() || source == target || !h.sees(source, target):
		return stop(note("segment_source", "source", name, "address", source.String()))
	case slices.ContainsFunc(h.clientsOf([]hostPort{{"tcp", port}}), func(c HostClient) bool { return c.Peer == source }):
		return stop(note("segment_in_use", "source", name, "port", at))
	case h.Init != "systemd":
		return stop(note("need_systemd"))
	}
	c := h.tableUnit(
		fmt.Sprintf("kyuu-close-%d-tcp-from-%s", port, inUnit(source)),
		fmt.Sprintf("close port %d/tcp to %s", port, source),
		fmt.Sprintf("chain prerouting { type filter hook prerouting priority -150; ct direction reply accept; %s saddr %s tcp dport %d drop; }", nftFamily(source), source, port))
	plan := core.RemediationPlan{
		Params:  map[string]string{"port": at, "source": source.String()},
		Variant: c.variant,
		Before:  []core.PlanNote{note("segment_cuts", "source", name, "port", at)},
		After:   []core.PlanNote{note("segment_others", "source", name, "address", source.String(), "port", at)},
	}
	h.apply(&plan, c.change, c.undo)
	return plan
}

// sees reports whether the packets that a machine sends to an address of the host arrive with the address the machine
// knows itself by. In between, a router or the network of a container can put its own address in its place.
func (h *Host) sees(source, target netip.Addr) bool {
	both := func(p netip.Prefix) bool { return p.Contains(source) && p.Contains(target) }
	return !source.IsPrivate() && !tailscaleNet.Contains(source) && source.IsGlobalUnicast() ||
		slices.ContainsFunc(h.Networks, func(n HostNetwork) bool { return !n.ofContainers() && both(n.Prefix) }) ||
		slices.ContainsFunc(h.Tunnels, func(t HostTunnel) bool { return slices.ContainsFunc(t.networks(), both) }) ||
		slices.ContainsFunc(h.Sockets, func(s HostSocket) bool {
			return slices.ContainsFunc(s.Clients, func(c HostClient) bool { return c.Peer == source })
		})
}

func inUnit(a netip.Addr) string { return strings.NewReplacer(".", "-", ":", "-").Replace(a.String()) }

func nftFamily(a netip.Addr) string {
	if a.Is4() {
		return "ip"
	}
	return "ip6"
}

/* ---------- To the internet ---------- */

// renderBlockOutbound refuses connections to an address, when more than a guess speaks against it: its owner lists it, or
// a program loaded a script from it, or uses it on a port of miners and backdoors. Any other address can be one that the
// owner needs, such as that of a payment provider, so the plan asks first.
func renderBlockOutbound(h *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	names := workloadsOf(f)
	name := sanitizeParam(strings.Join(names, ", "))
	ask := func(notes ...core.PlanNote) core.RemediationPlan {
		return core.RemediationPlan{Before: slices.Insert(notes, 1, h.whatIs(f, names)...)}
	}
	evidence := func(key string) string { return sanitizeParam(stringFromEvidence(f.Evidence, key)) }
	kind, script := evidence("indicator_kind"), f.Evidence["script_download"] == true
	switch {
	case f.RuleID == "egress.newly_registered_domain":
		return ask(note("whose_domain", "domain", evidence("registrable_domain"), "days", evidence("domain_age_days")))
	case f.RuleID == "egress.oob_service_endpoint":
		return ask(note("whose_service", "name", name, "service", evidence("service"),
			"domains", sanitizeParam(strings.Join(sliceFromEvidence(f.Evidence, "matched_domains"), ", "))), note("if_not_yours", "name", name))
	case kind == "unapproved_object_storage":
		return ask(note("whose_bucket", "name", name, "bucket", evidence("bucket")), note("if_not_yours", "name", name))
	}
	addr, err := netip.ParseAddr(evidence("destination_ip"))
	if err != nil {
		return ask(note("whose_name", "name", name, "domain", evidence("domain")), note("if_not_yours", "name", name))
	}
	b := core.OutboundBlock{Addr: addr}
	ip, address := addr.String(), net.JoinHostPort(addr.String(), evidence("port"))
	switch listed := kind != ""; {
	case slices.ContainsFunc(core.CloudflareNetworks, func(p netip.Prefix) bool { return p.Contains(addr) }):
		return ask(note("shared_address", "name", name, "address", ip))
	case listed || script:
		if h.loggedInFrom(addr) {
			return core.RemediationPlan{Before: []core.PlanNote{note("admin_address", "address", ip, "command", h.loginsFrom(ip))}}
		}
	case strings.Contains(evidence("reason"), "port"):
		b.Port, b.Proto = parseSafePort(evidence("port"), 0), "tcp"
		if evidence("proto") == "udp" {
			b.Proto = "udp"
		}
		ip = address
	default:
		return ask(note("whose_address", "name", name, "address", address, "ip", ip, "again", "kyuu audit"))
	}
	if h.Init != "systemd" {
		return core.RemediationPlan{Before: []core.PlanNote{note("need_systemd")}}
	}
	c := h.refuse(b)
	plan := core.RemediationPlan{Params: map[string]string{"destination": ip}, Variant: c.variant}
	if kind != "malicious_ip" { // that list is the owner's
		plan.Before = []core.PlanNote{note("maybe_yours", "name", name, "address", ip)}
	}
	plan.After = slices.Concat([]core.PlanNote{note("still_runs", "name", name)}, h.whatIs(f, names), []core.PlanNote{note("change_what_it_reads", "name", name)})
	h.apply(&plan, c.change, c.undo)
	return plan
}

// refuse makes the host refuse connections to an address, for its containers as well. A program that has one open now
// loses it as soon as it sends something. Until then nothing that the other side sends gets through: the first chain
// drops it, all but the resets of the host itself, which come back over lo with the address of the other side.
func (h *Host) refuse(b core.OutboundBlock) closing {
	fam := nftFamily(b.Addr)
	to := []string{fmt.Sprintf("%s daddr %s meta l4proto tcp reject with tcp reset", fam, b.Addr), fmt.Sprintf("%s daddr %s reject", fam, b.Addr)}
	from, what := "", b.Addr.String()
	if b.Port != 0 {
		to, from = []string{fmt.Sprintf("%s daddr %s %s dport %d reject", fam, b.Addr, b.Proto, b.Port)}, fmt.Sprintf(" %s sport %d", b.Proto, b.Port)
		if b.Proto == "tcp" {
			to[0] += " with tcp reset"
		}
		what = fmt.Sprintf("%s port %d/%s", b.Addr, b.Port, b.Proto)
	}
	chain := func(hook string, rules ...string) string {
		return fmt.Sprintf("chain %s { type filter hook %[1]s priority -150; %s; }", hook, strings.Join(rules, "; "))
	}
	return h.tableUnit(strings.ReplaceAll(b.Table(), "_", "-"), "refuse connections to "+what,
		chain("output", to...), chain("forward", to...),
		chain("prerouting", "iifname lo accept", fmt.Sprintf("%s saddr %s%s drop", fam, b.Addr, from)))
}

// loggedInFrom reports whether somebody is logged in over SSH from an address.
func (h *Host) loggedInFrom(a netip.Addr) bool {
	var ports []hostPort
	for _, p := range h.sshPorts() {
		ports = append(ports, hostPort{"tcp", p})
	}
	return slices.ContainsFunc(h.clientsOf(ports), func(c HostClient) bool { return c.Peer == a })
}

// loginsFrom shows who logged in over SSH from an address, and with which key.
func (h *Host) loginsFrom(ip string) string {
	return h.command([]step{run("journalctl -q -t sshd -t sshd-session | grep 'Accepted .* from %s '", ip)})
}

// workloadsOf names the programs or containers that a finding about outbound connections is about.
func workloadsOf(f core.Finding) []string {
	if names := sliceFromEvidence(f.Evidence, "workloads"); len(names) > 0 {
		return names
	}
	for _, key := range []string{"container", "workload", "process"} {
		if name := stringFromEvidence(f.Evidence, key); name != "" {
			return []string{name}
		}
	}
	return []string{f.Asset.Name}
}

// programNameParam matches the names of programs that a command can hold. Whoever starts a program chooses its name.
var programNameParam = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$`)

// whatIs shows the first program or container that a finding is about.
func (h *Host) whatIs(f core.Finding, names []string) []core.PlanNote {
	name := names[0]
	show := run("ps -o pid,user,lstart,args -C %s", name)
	if i := slices.IndexFunc(h.Containers, func(c HostContainer) bool { return c.Name == name }); i >= 0 {
		show = run("%s top %s", cmp.Or(h.Containers[i].Engine, "docker"), name)
		if !containerNameParam.MatchString(name) {
			return nil
		}
	} else if f.Asset.Type == "container" || name == f.Asset.Host || !programNameParam.MatchString(name) {
		return nil
	}
	return []core.PlanNote{note("see_program", "command", h.command([]step{show}))}
}

// renderLimitOutbound says what to think of before the host refuses what no rule names. Which addresses its programs
// need, only their owner knows.
func renderLimitOutbound(f core.Finding, _ map[string]string) (core.RemediationPlan, error) {
	return core.RemediationPlan{TemplateID: TemplateLimitOutbound, Before: []core.PlanNote{
		note("outbound_open", "where", sanitizeParam(strings.Join(sliceFromEvidence(f.Evidence, "policy_sources"), ", "))),
		note("outbound_needs"),
	}}, nil
}

// renderTunnelTool asks whether somebody needs the tool. It can be the only way into the host.
func renderTunnelTool(f core.Finding, _ map[string]string) (core.RemediationPlan, error) {
	return core.RemediationPlan{TemplateID: TemplateReviewTunnelTool, Before: []core.PlanNote{
		note("tunnel_tool", "tool", sanitizeParam(stringFromEvidence(f.Evidence, "tool"))),
	}}, nil
}

func renderModelAPI(h *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	names := workloadsOf(f)
	return core.RemediationPlan{Before: append([]core.PlanNote{note("model_api", "name", sanitizeParam(names[0]),
		"host", sanitizeParam(stringFromEvidence(f.Evidence, "destination_host")), "provider", sanitizeParam(stringFromEvidence(f.Evidence, "provider")))},
		h.whatIs(f, names)...)}
}

/* ---------- Names, routes and logins ---------- */

// These have no commands. They are settings at Cloudflare, of a web server or of an application, and KYUU sees what is
// missing there, but not who needs what.

// renderPublicName is about a management service that has a name at Cloudflare.
func renderPublicName(f core.Finding, _ map[string]string) (core.RemediationPlan, error) {
	name := sanitizeParam(stringFromEvidence(f.Evidence, "hostname"))
	plan := core.RemediationPlan{TemplateID: TemplatePublicName, Before: []core.PlanNote{note("name_private", "name", name)}}
	if f.Evidence["web_page"] == true {
		plan.Before = append(plan.Before, note("name_login", "name", name))
		if f.Evidence["access_read"] != true {
			plan.Before = append(plan.Before, note("access_unread"))
		}
	}
	return plan, nil
}

// webServer is what the settings of a web server are called.
type webServer struct{ name, login, limit string }

var webServers = map[string]webServer{
	"nginx":   {"nginx", "auth_basic, auth_basic_user_file", "limit_req (http: limit_req_zone)"},
	"caddy":   {"Caddy", "basic_auth", ""},
	"traefik": {"Traefik", "middlewares (basicAuth)", "middlewares (rateLimit)"},
	"k8s_ingress": {"Ingress", "nginx.ingress.kubernetes.io/auth-type (nginx) / traefik.ingress.kubernetes.io/router.middlewares (Traefik)",
		"nginx.ingress.kubernetes.io/limit-rps (nginx) / traefik.ingress.kubernetes.io/router.middlewares (Traefik)"},
}

// lineOf returns the file and the line of a finding that comes from the settings or the code of an application.
func lineOf(f core.Finding) (file, line string) {
	n, _ := toInt(f.Evidence["line"])
	return sanitizeParam(stringFromEvidence(f.Evidence, "config_path")), strconv.Itoa(n)
}

func renderRouteLogin(f core.Finding, _ map[string]string) (core.RemediationPlan, error) {
	server := webServers[stringFromEvidence(f.Evidence, "proxy_kind")]
	file, line := lineOf(f)
	add := note("route_login", "file", file, "line", line, "setting", server.login)
	if line == "0" { // read from the cluster
		add = note("ingress_login", "file", file, "setting", server.login)
	}
	return core.RemediationPlan{TemplateID: TemplateRouteLogin, Before: []core.PlanNote{
		note("route_open", "proxy", server.name, "route", sanitizeParam(f.Asset.Name)), add,
	}}, nil
}

func renderRequestLimit(f core.Finding, _ map[string]string) (core.RemediationPlan, error) {
	file, line := lineOf(f)
	set := note("limit_code", "file", file)
	if server, ok := webServers[stringFromEvidence(f.Evidence, "proxy_kind")]; ok {
		set = note("request_limit", "proxy", server.name, "route", sanitizeParam(f.Asset.Name), "file", file, "line", line, "setting", server.limit)
	} else if setting := sanitizeParam(stringFromEvidence(f.Evidence, "setting_name")); setting != "" {
		set = note("limit_off", "file", file, "line", line, "setting", setting)
	}
	return core.RemediationPlan{TemplateID: TemplateRequestLimit, Before: []core.PlanNote{set, note("limit_visitors")}}, nil
}

func renderLoginExpiry(f core.Finding, _ map[string]string) (core.RemediationPlan, error) {
	file, line := lineOf(f)
	if f.Evidence["accepts_expired"] == true {
		return core.RemediationPlan{TemplateID: TemplateLoginExpiry, Before: []core.PlanNote{note("expiry_ignored", "file", file, "line", line)}}, nil
	}
	plan := core.RemediationPlan{TemplateID: TemplateLoginExpiry, Before: []core.PlanNote{note("expiry_code", "file", file, "line", line)}}
	if setting := sanitizeParam(stringFromEvidence(f.Evidence, "setting_name")); setting != "" {
		plan.Before = []core.PlanNote{note("expiry_setting", "file", file, "line", line, "setting", setting)}
	}
	if stringFromEvidence(f.Evidence, "policy_kind") == "jwt_lifecycle" {
		plan.Before = append(plan.Before, note("expiry_old"))
	}
	return plan, nil
}
