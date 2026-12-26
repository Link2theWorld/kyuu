package zerotrust

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/website"
)

// passedOn is a service that strangers reach because a web server passes them on to it.
type passedOn struct {
	exposure
	// onHost is false when its port is one of a container or of another machine.
	onHost bool
	web    publicWebServer
	door   core.Reachability // of the port where strangers come in
	routes []website.Route   // with the ways in which the web server names the service
}

// routeFindings reports the services of some kinds that a web server passes strangers on to, one for each service.
func routeFindings(eval core.EvalContext, ruleID string, kinds ...core.ServiceKind) []core.Finding {
	type owner struct{ target, conf, service, container string }
	at := map[owner]int{}
	var found []passedOn
	sockets := collectClassifiedSockets(eval)
	for _, w := range publicWebServers(eval) {
		for _, r := range w.Routes {
			door, public := w.at(r.Port)
			if !public || !r.Public {
				continue
			}
			for _, to := range r.To {
				s, onHost := w.behind(eval, to, r.Name, sockets)
				if !s.known || s.guess || !slices.Contains(kinds, s.svc.Kind) || !s.svc.ForOwner("tcp", cmp.Or(s.containerPort, s.port), r.Port) {
					continue
				}
				o := owner{w.targetID, w.Container + "|" + w.Conf, s.svc.Slug, s.container}
				i, seen := at[o]
				if !seen {
					i = len(found)
					at[o], found = i, append(found, passedOn{exposure{s.serviceBehind, []socketCandidate{s}}, onHost, w, door.reachability, nil})
				}
				routes := found[i].routes
				j := slices.IndexFunc(routes, func(o website.Route) bool { return o.URL("") == r.URL("") && o.File == r.File && o.Line == r.Line })
				if j < 0 {
					j = len(routes)
					routes = append(routes, r)
					routes[j].To = nil
				}
				if !slices.Contains(routes[j].To, to) {
					routes[j].To = append(routes[j].To, to)
				}
				found[i].routes = routes
			}
		}
	}
	now := evalNow(eval)
	var findings []core.Finding
	for _, p := range found {
		// People publish a registry or a search index with a login on purpose.
		if asks, _ := p.login(); !asks || ruleID != RuleZT02PublicDatabase {
			findings = append(findings, p.finding(eval, ruleID, now))
		}
	}
	return findings
}

// behind returns the program at an address to which the web server passes a website on, and whether that is a port of the
// host. For another one, bindAddress is where the host reaches it, or "" when that is not known.
func (w publicWebServer) behind(eval core.EvalContext, to, site string, sockets []socketCandidate) (s socketCandidate, onHost bool) {
	_, address, _ := strings.Cut(to, "://")
	host, number, _ := net.SplitHostPort(address)
	port, _ := strconv.Atoi(number)
	s = socketCandidate{targetID: w.targetID, proto: "tcp", port: port}
	boxes := eval.TargetFacts(w.targetID, "container.runtime")
	i := slices.IndexFunc(boxes, func(c core.Fact) bool { return w.Container != "" && strVal(c.Data, "name") == w.Container })
	bridged, project := false, ""
	if i >= 0 {
		bridged, project = strVal(boxes[i].Data, "network_mode") != "host", strVal(boxes[i].Data, "compose_project")
	}
	seen := false
	find := func(matches func(socketCandidate) bool) bool {
		i := slices.IndexFunc(sockets, func(s socketCandidate) bool { return s.targetID == w.targetID && s.proto == "tcp" && matches(s) })
		if i >= 0 {
			s, seen = sockets[i], true
		}
		return i >= 0
	}
	if isHostAddress(eval, w.targetID, host, bridged) {
		onHost = find(func(s socketCandidate) bool { return s.port == port })
	} else if c := containerAt(boxes, host, project); c != nil {
		name := strVal(c.Data, "name")
		if onHost = find(func(s socketCandidate) bool { return s.container == name && s.containerPort == port }); !onHost {
			image := strVal(c.Data, "image")
			seen = true
			s.container, s.containerPort, s.version = name, port, core.ImageVersion(image)
			s.svc, s.guess, s.known = core.FindService(core.Listener{Image: image, Port: port, Proto: "tcp"})
			s.authEnabled, s.hasAuthInfo = s.svc.LoginFrom(slices.Concat(strSliceVal(c.Data, "flags"), strSliceVal(c.Data, "env_names"), strSliceVal(c.Data, "settings")))
			if at := strSliceVal(c.Data, "addresses"); len(at) > 0 {
				s.bindAddress = at[0]
			}
		}
	} else if _, err := netip.ParseAddr(host); err == nil {
		s.bindAddress = host // of another machine
	}
	// Names tell what the audit does not see, and whether it is right about a program that it knows by its port only.
	if named, ok := panelBehindProxy(to, site, nil, w.targetID); ok && (!seen || s.guess && s.svc.Slug == named.Slug) {
		s.svc, s.known, s.guess = named, true, false
	}
	return s, onHost
}

// isHostAddress reports whether an address in the settings of a web server means the host. bridged is true for a web
// server in a container with a network of its own.
func isHostAddress(eval core.EvalContext, targetID, host string, bridged bool) bool {
	if host == "host.docker.internal" || host == "host.containers.internal" || !bridged && isLoopbackAddr(host) {
		return true
	}
	return slices.ContainsFunc(eval.TargetFacts(targetID, "host.network"), func(f core.Fact) bool {
		return slices.ContainsFunc(strSliceVal(f.Data, "addresses"), func(a string) bool {
			_, address, _ := strings.Cut(a, " ")
			address, _, _ = strings.Cut(address, "/")
			return address == host
		})
	})
}

// containerAt returns the container with a name, a service of Compose or an address. Services of the project come first,
// because other projects can have some with the same name.
func containerAt(boxes []core.Fact, host, project string) *core.Fact {
	var other *core.Fact
	for i := range boxes {
		data := boxes[i].Data
		service := strVal(data, "compose_service") == host
		if strVal(data, "name") == host || slices.Contains(strSliceVal(data, "addresses"), host) || service && strVal(data, "compose_project") == project {
			return &boxes[i]
		}
		if service && other == nil {
			other = &boxes[i]
		}
	}
	return other
}

func (p passedOn) finding(eval core.EvalContext, ruleID string, now time.Time) core.Finding {
	s, first := p.sockets[0], p.routes[0]
	address := p.web.targetID
	for _, f := range eval.TargetFacts(p.web.targetID, "host.network") {
		address = cmp.Or(strVal(f.Data, "address"), address)
	}
	var sites []map[string]any
	var urls []string
	for _, r := range p.routes {
		site := map[string]any{"url": r.URL(address), "name": r.Name, "to": r.To, "config_path": r.File, "line": r.Line, "fits": r.Fits, "sum": r.Sum}
		if len(r.Match) > 0 {
			site["match"] = r.Match
		}
		sites = append(sites, site)
		if u := r.URL(address); !slices.Contains(urls, u) {
			urls = append(urls, u)
		}
	}
	ev := map[string]any{
		"zt_law": string(core.LawZT02), "service": p.svc.Slug, "service_kind": string(p.svc.Kind), "service_port": s.port,
		"port": first.Port, "upstream": first.To[0], "server": p.web.Kind, "main_config_path": p.web.Conf, "websites": sites,
	}
	if p.web.Container != "" {
		ev["container"] = p.web.Container
	}
	id := fmt.Sprintf("%s:proxy:%s", p.web.targetID, p.svc.Slug)
	if p.container != "" {
		ev["service_container"] = p.container
		id += ":" + p.container
	}
	if !p.onHost {
		ev["service_address"] = s.bindAddress
	}
	severity, access := p.access(ruleID, ev)
	f := core.Finding{
		RuleID: ruleID, Module: ModuleID, Title: fmt.Sprintf("%s open to the internet through %s", p.svc.Display, cmp.Or(first.Name, p.web.Kind)) + access,
		Severity: severity, Impact: p.svc.EffectiveImpact(),
		Asset: core.Asset{
			Type: "proxy_route", ID: id, Name: p.svc.Display, Host: p.web.targetID,
			Location: cmp.Or(first.File, p.web.Conf), Scope: core.AssetScopeHost,
		},
		Reachability: core.Reachability{
			Level: p.door.Level, Verified: p.door.Verified, Sources: append(slices.Clone(p.door.Sources), "proxy_route"), Detail: strings.Join(urls, ", "),
		},
		Remediation: core.RemediationPlan{TemplateID: remediation.TemplateZT02CloseRoute},
		Status:      core.StatusNew, FirstSeenAt: now, LastSeenAt: now,
	}
	f.SetEvidence(ev)
	f.EnsureFingerprint(p.svc.Slug + ":" + p.container + ":" + p.web.Conf)
	attachSingleRemediation(&f)
	return f
}
