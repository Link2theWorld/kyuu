package zerotrust

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// serviceBehind is what an audit knows about the program behind a socket.
type serviceBehind struct {
	svc core.Service
	// known is false when no evidence names a service, guess true when only the number of the port does.
	known, guess  bool
	container     string
	containerPort int
	version       string
}

// identifyService names the service behind a host.socket fact. For a port that a container engine holds, the container
// tells: the collector has linked the two already, and a Docker proxy reports the container apart from the socket.
func identifyService(eval core.EvalContext, f core.Fact, proto string, port int) serviceBehind {
	b := serviceBehind{container: strVal(f.Data, "container"), version: strVal(f.Data, "version")}
	b.containerPort, _ = intVal(f.Data, "container_port")
	l := core.Listener{
		Process: strVal(f.Data, "process"), Unit: strVal(f.Data, "unit"), Exe: strVal(f.Data, "exe"),
		Package: strVal(f.Data, "package"), Proto: proto,
	}
	for _, c := range eval.TargetFacts(f.TargetID, "container.runtime") {
		name := strVal(c.Data, "name")
		linked := b.container != "" && b.container == name
		if b.container == "" && core.FrontProcess(l.Process) {
			for _, p := range core.PublishedPorts(strSliceVal(c.Data, "ports")) {
				if p.Host == port {
					linked, b.container, b.containerPort = true, name, p.Container
				}
			}
		}
		if linked {
			l.Image = strVal(c.Data, "image")
			b.version = core.ImageVersion(l.Image)
			break
		}
	}
	l.Port = cmp.Or(b.containerPort, port)
	if guess, _ := boolVal(f.Data, "service_guess"); !guess {
		b.svc, b.known = core.ServiceNamed(strVal(f.Data, "service"))
	}
	if !b.known {
		b.svc, b.guess, b.known = core.FindService(l)
	}
	if b.guess {
		b.version = "" // of whatever the image holds
	}
	return b
}

// forOwner reports whether the port is for those who run the service behind it.
func (s socketCandidate) forOwner() bool {
	return s.known && !isWindowsRemoteSocket(s) && s.svc.ForOwner(s.proto, cmp.Or(s.containerPort, s.port), s.port)
}

// exposure is a service with its ports that strangers reach though they are for its owner.
type exposure struct {
	serviceBehind
	sockets []socketCandidate // the port that names the finding first
}

// exposures returns the services of some kinds that strangers reach, one for all the ports of a service on the host or
// in a container.
func exposures(eval core.EvalContext, kinds []core.ServiceKind) []exposure {
	type owner struct{ target, service, container string }
	at := map[owner]int{}
	var out []exposure
	sockets := collectClassifiedSockets(eval)
	for _, s := range sockets {
		if !slices.Contains(kinds, s.svc.Kind) || !s.forOwner() || !s.reachability.IsPublic() {
			continue
		}
		if s.svc.Peers && s.proto == "tcp" && slices.ContainsFunc(sockets, func(u socketCandidate) bool {
			return u.proto == "udp" && u.port == s.port && u.targetID == s.targetID
		}) {
			continue // for the machines it shares files with
		}
		o := owner{s.targetID, s.svc.Slug, s.container}
		i, seen := at[o]
		if !seen {
			i = len(out)
			at[o], out = i, append(out, exposure{serviceBehind: s.serviceBehind})
		}
		out[i].guess = out[i].guess && s.guess
		out[i].sockets = append(out[i].sockets, s)
	}
	for _, e := range out {
		rank := func(s socketCandidate) int {
			i := slices.Index(e.svc.Ports, cmp.Or(s.containerPort, s.port))
			if i < 0 {
				i = len(e.svc.Ports)
			}
			if s.proto == "udp" {
				i += len(e.svc.Ports) + 1
			}
			return i
		}
		slices.SortStableFunc(e.sockets, func(a, b socketCandidate) int { return cmp.Compare(rank(a), rank(b)) })
	}
	return out
}

// login reports whether the service asks for a login, and whether the audit knows that or it is what the service does
// unless somebody changes it.
func (e exposure) login() (asks, known bool) {
	asks = true
	for _, s := range e.sockets {
		if s.hasAuthInfo {
			known = true
			asks = asks && s.authEnabled
		}
	}
	if known {
		return asks, true
	}
	if e.svc.Login == core.LoginNone {
		asks = !slices.ContainsFunc(e.sockets, func(s socketCandidate) bool { return !slices.Contains(e.svc.CertificatePorts, s.port) })
		return asks, !asks
	}
	return e.svc.AsksLogin(e.version), false
}

// access says in the evidence and in the title of a finding who gets into the service, and returns how bad that is.
func (e exposure) access(ruleID string, ev map[string]any) (severity core.RiskLevel, title string) {
	asks, known := e.login()
	if known {
		ev["auth_enabled"] = asks
		if !asks && !e.guess && ruleID == RuleZT02PublicManagementPanel {
			title = " · no auth"
		}
	}
	if s := e.sockets[0]; s.hasSignup {
		ev["signup_open"] = s.signupOpen
		if s.signupOpen {
			title += " · signup open"
		}
	}
	return e.svc.Risk(asks, known), title
}

func exposureFindings(eval core.EvalContext, ruleID string, kinds ...core.ServiceKind) []core.Finding {
	now := evalNow(eval)
	var findings []core.Finding
	for _, e := range exposures(eval, kinds) {
		findings = append(findings, e.finding(eval, ruleID, now))
	}
	return findings
}

func (e exposure) finding(eval core.EvalContext, ruleID string, now time.Time) core.Finding {
	s := e.sockets[0]
	var numbers, ports []string
	for _, p := range e.sockets {
		if n := fmt.Sprint(p.port); !slices.Contains(numbers, n) {
			numbers = append(numbers, n)
		}
		ports = append(ports, fmt.Sprintf("%d/%s", p.port, p.proto))
	}
	ev := map[string]any{
		"zt_law":       string(core.LawZT02),
		"service":      e.svc.Slug,
		"service_kind": string(e.svc.Kind),
		"process":      s.process,
		"bind_address": s.bindAddress,
		"port":         s.port,
		"proto":        s.proto,
	}
	if len(ports) > 1 {
		ev["ports"] = ports
	}
	if e.container != "" {
		ev["container"] = e.container
	}
	title := fmt.Sprintf("%s %s open to the internet", e.svc.Display, strings.Join(numbers, ", "))
	if e.guess {
		ev["service_guess"] = true
		title = fmt.Sprintf("Port %s open to the internet · looks like %s", strings.Join(numbers, ", "), e.svc.Display)
	}
	severity, access := e.access(ruleID, ev)
	f := core.Finding{
		RuleID:   ruleID,
		Module:   ModuleID,
		Title:    title + access,
		Severity: severity,
		Impact:   e.svc.EffectiveImpact(),
		Asset: core.Asset{
			Type:     "socket",
			ID:       fmt.Sprintf("%s:%s:%d", s.targetID, s.proto, s.port),
			Name:     e.svc.Display,
			Host:     s.targetID,
			Location: fmt.Sprintf("%s:%d", s.bindAddress, s.port),
			Scope:    core.AssetScopeHost,
		},
		Reachability: s.reachability,
		Remediation:  core.RemediationPlan{TemplateID: remediation.TemplateZT02ClosePort},
		Status:       core.StatusNew,
		FirstSeenAt:  now,
		LastSeenAt:   now,
	}
	f.SetEvidence(ev)
	f.EnsureFingerprint(fmt.Sprintf("%s:%d", e.svc.Slug, s.port))
	if isWindowsTarget(eval, s.targetID) {
		f.Remediation = winExposureRemediation(winSocketFirewall(eval, s), s)
	}
	attachSingleRemediation(&f)
	return f
}

// panelBehindProxy names the panel that a reverse proxy publishes: by the name of the site or of the upstream, or by the
// port of this host that the proxy passes requests on to.
func panelBehindProxy(upstream, site string, sockets []socketCandidate, targetID string) (core.Service, bool) {
	if ai, ok := core.AIServiceForHostname(site); ok {
		return ai, true
	}
	for _, svc := range core.Services {
		if !svc.AI && slices.ContainsFunc(svc.Hostnames, func(n string) bool { return strings.Contains(upstream+" "+site, n) }) {
			return svc, true
		}
	}
	for _, s := range sockets {
		if s.targetID == targetID && s.known && len(s.svc.Hostnames) > 0 &&
			(strings.Contains(upstream, fmt.Sprintf("127.0.0.1:%d", s.port)) || strings.Contains(upstream, fmt.Sprintf("localhost:%d", s.port))) {
			return s.svc, true
		}
	}
	return core.Service{}, false
}
