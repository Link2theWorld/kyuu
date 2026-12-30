package zerotrust

import (
	"cmp"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/website"
)

// Rules about the web servers that run on a host.
const (
	RuleProxyMissingSSLRejectHandshake = "proxy.missing_ssl_reject_handshake"
	RuleProxyVersionShown              = "proxy.version_shown"
	RuleProxyVisitorsHidden            = "proxy.visitors_hidden"
	RuleProxyScriptsInUploads          = "proxy.scripts_in_uploads"
)

// IsWebServerRule reports whether ruleID is one of the rules about the web servers that run on a host.
func IsWebServerRule(ruleID string) bool {
	return ruleID == RuleProxyMissingSSLRejectHandshake || ruleID == RuleProxyVersionShown || ruleID == RuleProxyVisitorsHidden ||
		ruleID == RuleProxyScriptsInUploads
}

// publicWebServer is a web server that strangers reach.
type publicWebServer struct {
	website.WebServer
	targetID string
	sockets  []socketCandidate
}

func publicWebServers(eval core.EvalContext) []publicWebServer {
	return slices.DeleteFunc(webServers(eval), func(w publicWebServer) bool { return len(w.sockets) == 0 })
}

// webServers returns also those that no stranger reaches, without a socket.
func webServers(eval core.EvalContext) []publicWebServer {
	facts := eval.FactsOfKind(core.FactKindHostWebServer)
	if len(facts) == 0 {
		return nil
	}
	sockets := collectClassifiedSockets(eval)
	var out []publicWebServer
	for _, f := range facts {
		w := publicWebServer{WebServer: website.FromData(f.Data), targetID: f.TargetID}
		for _, s := range sockets {
			mine := s.container == w.Container && (w.Container != "" || s.process == path.Base(w.Exe))
			if mine && s.targetID == f.TargetID && s.proto == "tcp" && s.reachability.IsPublic() {
				w.sockets = append(w.sockets, s)
			}
		}
		out = append(out, w)
	}
	return out
}

// at returns the socket on a port that strangers reach.
func (w publicWebServer) at(port int) (socketCandidate, bool) {
	i := slices.IndexFunc(w.sockets, func(s socketCandidate) bool { return s.port == port })
	if i < 0 {
		return socketCandidate{}, false
	}
	return w.sockets[i], true
}

func (w publicWebServer) finding(eval core.EvalContext, ruleID, title, explanation string, s socketCandidate, ev map[string]any) core.Finding {
	name := w.Kind
	if w.Container != "" {
		name += " · " + w.Container
	}
	f := core.Finding{
		RuleID: ruleID, Module: ModuleID, Title: title + " · " + name, Severity: core.RiskLow, Impact: core.ImpactLow,
		Asset: core.Asset{
			Type: "proxy_config", ID: strings.Join([]string{w.targetID, "web", cmp.Or(w.Container, "-"), w.Conf}, ":"), Name: name, Host: w.targetID,
			Location: w.Conf, Scope: core.AssetScopeHost,
		},
		Reachability: s.reachability, Explanation: explanation,
		Status: core.StatusNew, FirstSeenAt: evalNow(eval), LastSeenAt: evalNow(eval),
	}
	ev["server"], ev["main_config_path"] = w.Kind, w.Conf
	if w.Container != "" {
		ev["container"] = w.Container
	}
	f.SetEvidence(ev)
	f.EnsureFingerprint(w.Container + "|" + w.Conf)
	return f
}

// shownCertificates returns the addresses at which strangers get a certificate without naming a website, and the names
// of websites that are in it.
func (w publicWebServer) shownCertificates() (at []website.TLSAddress, names []string) {
	for _, a := range w.TLS {
		shown := slices.DeleteFunc(slices.Clone(a.Certificate), website.Placeholder)
		if _, public := w.at(a.Port); !public || !a.Public || a.Refuses || len(shown) == 0 {
			continue
		}
		at = append(at, a)
		for _, n := range shown {
			if !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
	}
	return at, names
}

// evaluateProxyMissingSSLRejectHandshake reports web servers that show the certificate of a website to whoever connects
// to their address. The name matters most behind Cloudflare: with it, others find the address and go around Cloudflare.
func evaluateProxyMissingSSLRejectHandshake(eval core.EvalContext) ([]core.Finding, error) {
	var findings []core.Finding
	cloudflare := behindCloudflare(eval)
	for _, w := range publicWebServers(eval) {
		at, names := w.shownCertificates()
		if len(at) == 0 {
			continue
		}
		var listen []string
		for _, a := range at {
			listen = append(listen, a.Listen)
		}
		s, _ := w.at(at[0].Port)
		f := w.finding(eval, RuleProxyMissingSSLRejectHandshake,
			fmt.Sprintf("Certificate on port %d names %s to everybody", at[0].Port, someOf(names)),
			fmt.Sprintf("Whoever connects to port %d of this server and names no website gets a certificate with these names: %s.",
				at[0].Port, strings.Join(names, ", ")),
			s, map[string]any{
				"zt_law": string(core.LawZT02), "port": at[0].Port, "listen": listen, "certificate_names": names,
				"config_path": at[0].File, "line": at[0].Line,
			})
		if slices.ContainsFunc(at, func(a website.TLSAddress) bool { return a.Origin }) || cloudflare(w.targetID, names) {
			f.Severity = core.RiskMedium
			f.Explanation += " These websites are behind Cloudflare. With the names, others find the address of the server and go around Cloudflare."
			f.Evidence["behind_cloudflare"] = true
		}
		f.Remediation.TemplateID = remediation.TemplateProxyRejectBareIPTLS
		findings = append(findings, f)
	}
	sortFindingsByRuleAsset(findings)
	return findings, nil
}

// someOf names the first of several things.
func someOf(names []string) string {
	if len(names) == 1 {
		return names[0]
	}
	return fmt.Sprintf("%s and %d more", names[0], len(names)-1)
}

// behindCloudflare returns a function that reports whether Cloudflare passes on the visitors of a host or of one of the
// given names.
func behindCloudflare(eval core.EvalContext) func(targetID string, names []string) bool {
	domains, addresses, targets := collectCloudflareProxiedSignals(eval)
	return func(targetID string, names []string) bool {
		if targets[targetID] || slices.ContainsFunc(names, func(n string) bool { return slices.Contains(domains, n) }) {
			return true
		}
		return slices.ContainsFunc(eval.TargetFacts(targetID, "host.meta"), func(f core.Fact) bool {
			return addresses[strVal(f.Data, "public_ip")]
		})
	}
}

// evaluateProxyVersionShown reports web servers that send their version with every answer. Whoever looks for servers
// with a hole that has just become known picks them by it.
func evaluateProxyVersionShown(eval core.EvalContext) ([]core.Finding, error) {
	var findings []core.Finding
	for _, w := range publicWebServers(eval) {
		if !w.VersionShown {
			continue
		}
		s := w.sockets[0]
		f := w.finding(eval, RuleProxyVersionShown, w.Kind+" sends its version with every answer",
			fmt.Sprintf("The answers on port %d carry the version of %s. Others can look for servers with a version that has a known hole.", s.port, w.Kind),
			s, map[string]any{"zt_law": string(core.LawZT05), "port": s.port})
		if w.Version != "" {
			f.Evidence["version"] = w.Version
		}
		f.Remediation.TemplateID = remediation.TemplateProxyHideVersion
		findings = append(findings, f)
	}
	sortFindingsByRuleAsset(findings)
	return findings, nil
}

// evaluateProxyScriptsInUploads reports web servers that run scripts from the directory into which a shop or a blog puts
// the files of its visitors. A hole that lets somebody leave a file there then lets him run programs.
func evaluateProxyScriptsInUploads(eval core.EvalContext) ([]core.Finding, error) {
	var findings []core.Finding
	for _, w := range publicWebServers(eval) {
		var dirs []string
		var sites []map[string]any
		var s socketCandidate
		for _, d := range w.Scripts {
			at, public := w.at(d.Port)
			if !public {
				continue
			}
			if len(sites) == 0 {
				s = at
			}
			if !slices.Contains(dirs, d.Dir) {
				dirs = append(dirs, d.Dir)
			}
			sites = append(sites, map[string]any{"program": d.Program, "path": d.Dir, "url": d.URL, "config_path": d.File, "line": d.Line, "rule": d.Rule})
		}
		if len(sites) == 0 {
			continue
		}
		f := w.finding(eval, RuleProxyScriptsInUploads, "Scripts run in the upload directory of "+strVal(sites[0], "program"),
			fmt.Sprintf("%s has PHP run the scripts in %s. Visitors can put files there if the program has a hole.", w.Kind, strings.Join(dirs, ", ")),
			s, map[string]any{"zt_law": string(core.LawZT05), "port": s.port, "paths": dirs, "websites": sites})
		f.Severity, f.Impact = core.RiskMedium, core.ImpactServiceCompromise
		f.Remediation.TemplateID = remediation.TemplateProxyRefuseScripts
		findings = append(findings, f)
	}
	sortFindingsByRuleAsset(findings)
	return findings, nil
}

// evaluateProxyVisitorsHidden reports web servers whose log has the address of a proxy in place of the visitors'. Whatever
// one of them does, it looks as if the proxy did it, and a block would turn everybody away.
func evaluateProxyVisitorsHidden(eval core.EvalContext) ([]core.Finding, error) {
	var findings []core.Finding
	for _, w := range webServers(eval) {
		p := w.Hidden
		if p == nil {
			continue
		}
		who := map[string]string{website.ProxyCloudflare: "Cloudflare", website.ProxyLocal: "a program on this server"}[p.Kind]
		if who == "" {
			who = strings.Join(p.From, ", ")
		}
		s := socketCandidate{reachability: core.Reachability{Level: core.ReachInternalOnly}}
		if len(w.sockets) > 0 {
			s = w.sockets[0]
		}
		f := w.finding(eval, RuleProxyVisitorsHidden, "The log has the address of a proxy in place of the visitors'",
			fmt.Sprintf("%d of the last requests in %s come from %s, sent by %d different browsers. KYUU cannot tell the visitors apart, and blocks none of them.",
				p.Requests, p.Log, who, p.Browsers),
			s, map[string]any{"zt_law": string(core.LawZT05), "proxy": p.Kind, "log": p.Log, "requests": p.Requests, "browsers": p.Browsers})
		if len(p.From) > 0 {
			f.Evidence["from"] = p.From
		}
		f.Remediation.TemplateID = remediation.TemplateProxyVisitorAddress
		findings = append(findings, f)
	}
	sortFindingsByRuleAsset(findings)
	return findings, nil
}
