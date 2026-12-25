package remediation

import (
	"cmp"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/website"
)

var (
	siteNameParam = regexp.MustCompile(`^[A-Za-z0-9.-]{1,100}$`)
	routePathOf   = regexp.MustCompile(`^/[A-Za-z0-9._~*/-]{0,100}$`)
	checksumParam = regexp.MustCompile(`^[0-9]{1,10}$`)
)

// renderCloseRoute makes a web server refuse strangers where it passes them on to a panel or a database. Private networks
// get in there as before, and its owner opens the service over SSH.
func renderCloseRoute(h *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	ev := f.Evidence
	w, sites := h.webServer(f), mapsFromEvidence(ev, "websites")
	if w == nil || len(sites) == 0 {
		return withheld(h.routeElsewhere(f))
	}
	var urls []string
	var lines []siteLine
	sums := map[string]string{} // of the files
	paths := sliceFromEvidence(sites[0], "match")
	for _, s := range sites {
		n, _ := toInt(s["line"])
		lines = append(lines, siteLine{stringFromEvidence(s, "config_path"), n})
		sums[stringFromEvidence(s, "config_path")] = stringFromEvidence(s, "sum")
		if u := stringFromEvidence(s, "url"); !slices.Contains(urls, u) {
			urls = append(urls, u)
		}
	}
	url, name := strings.Join(urls, ", "), f.Asset.Name
	allow := h.insideNetworks(w)
	byHand := ruleByHand(w.Kind, allow, paths)
	unusual := !plainPath(w.Exe) || !plainPath(w.Conf) || w.Container != "" && !containerNameParam.MatchString(w.Container) ||
		w.Kind == "caddy" && w.Container == "" && w.Conf != "/etc/caddy/Caddyfile" || slices.Contains(w.Others, w.Exe) ||
		slices.ContainsFunc(paths, func(p string) bool { return !routePathOf.MatchString(p) })
	svc, _ := core.ServiceNamed(stringFromEvidence(ev, "service"))
	switch {
	case svc.Shell && !h.answersSSH():
		return withheld(note("need_ssh", "port", stringFromEvidence(ev, "port")))
	case w.Container == "" && len(w.Others) > 0:
		return withheld(othersChange(w))
	case slices.ContainsFunc(lines, func(l siteLine) bool { return l.file == "" }):
		return withheld(note("route_in_image", "container", w.Container, "url", url, "rule", byHand))
	}
	for i, s := range sites {
		if unusual || s["fits"] != true || !plainPath(lines[i].file) || !checksumParam.MatchString(sums[lines[i].file]) || !slices.Equal(sliceFromEvidence(s, "match"), paths) {
			return withheld(note("route_by_hand", "file", lines[i].file, "url", url, "name", name, "rule", byHand))
		}
	}
	if svc.Shell && h.Init != "systemd" {
		return withheld(note("need_systemd"))
	}

	// Another panel in the same file has another mark, so that the undo of one leaves the rule of the other.
	mark := "kyuu-" + shortHash(f.Asset.ID+" "+w.Conf+" "+url)
	label := mark
	if site := stringFromEvidence(sites[0], "name"); siteNameParam.MatchString(site) {
		label = "for " + site + ", " + mark
	}
	plan := core.RemediationPlan{Variant: variantOf(w, w.Kind)}
	closes := note("route_closes", "url", url)
	if len(allow) == 0 {
		plan.Variant += "_all"
		closes = note("route_closes_all", "url", url)
	}
	plan.Before = []core.PlanNote{closes}
	if way, address := h.wayTo(f); way != "" && svc.Shell {
		plan.Before = append(plan.Before, note("route_ssh_first", "command", way, "name", name, "address", address))
	} else if way != "" {
		plan.After = append(plan.After, note("route_over_ssh", "name", name, "command", way, "address", address))
	}
	plan.After = append(plan.After, note("route_check", "url", urls[0]))

	var files []string
	var check []step
	at := map[string][]string{}
	slices.SortFunc(lines, func(a, b siteLine) int { return cmp.Or(strings.Compare(a.file, b.file), a.line-b.line) })
	for _, l := range slices.Compact(lines) {
		if at[l.file] = append(at[l.file], strconv.Itoa(l.line)); len(at[l.file]) == 1 {
			files = append(files, l.file)
			// A line that the audit has counted can be in another website once somebody has changed the file. The lines of
			// the rule itself do not count.
			check = append(check, run(`sh -c '[ "$(grep -avF %s %s | cksum | cut -d" " -f1)" = %s ] || { echo "%[2]s has changed since the audit. Run kyuu audit again."; exit 1; }'`,
				mark, l.file, sums[l.file]))
		}
	}
	if panel := writtenBy(files[0]); panel != "" {
		plan.After = append(plan.After, note("route_rewritten", "panel", panel))
	}
	args := []string{w.Engine, w.Container, w.Exe, w.Conf, "    " + strings.Join(refuseStrangers(w.Kind, allow, paths, mark, " # Added by KYUU "+label), "\n    ")}
	for _, file := range files {
		args = append(args, strings.Join(at[file], ",")+":"+file)
	}
	change, undo := []step{script(hideFile, args...)}, withoutRule(w, mark, files)
	if svc.Shell {
		starts := w.Kind + ".service"
		if w.Container != "" {
			starts = map[string]string{"docker": "docker.service", "podman": "podman-restart.service"}[w.Engine]
		}
		h.applyGuarded(&plan, strings.Replace(mark, "kyuu", "route", 1), change, undo, starts)
	} else {
		h.apply(&plan, change, undo)
	}
	plan.Commands[0] = h.command(check) + " &&\n  " + plan.Commands[0]
	return plan
}

// writtenBy returns the program that writes a settings file again each time somebody changes the website in it.
func writtenBy(file string) string {
	switch {
	case strings.HasPrefix(file, "/www/server/panel/vhost/"):
		return "BT Panel"
	case strings.Contains(file, "/1panel/"):
		return "1Panel"
	case strings.Contains(file, "/nginx/proxy_host/"):
		return "Nginx Proxy Manager"
	}
	return ""
}

// refuseStrangers returns the lines that make a web server refuse who comes from none of the networks. With paths, the
// rule of Caddy is for requests to them alone. Each line has the name in it or the label at its end, so that the undo
// finds them all.
func refuseStrangers(server string, allow, paths []string, name, label string) []string {
	if server != "caddy" {
		rule := "deny all;"
		for _, n := range slices.Backward(allow) {
			rule = "allow " + n + "; " + rule
		}
		return []string{rule + label}
	}
	who := "not remote_ip " + strings.Join(allow, " ")
	if len(allow) == 0 {
		who = "path *"
	}
	respond := "respond @" + name + " 403" + label
	if len(paths) == 0 {
		return []string{"@" + name + " " + who + label, respond}
	}
	return []string{"@" + name + " {", "    " + who + label, "    path " + strings.Join(paths, " ") + label, "}" + label, respond}
}

// ruleByHand is the rule for somebody who writes it into the settings himself.
func ruleByHand(server string, allow, paths []string) string {
	return "\n" + strings.Join(refuseStrangers(server, allow, paths, "strangers", ""), "\n")
}

// withoutRule takes the lines with a mark out of some files. A service can run these steps, unlike the script that adds
// the lines. Like the script, they open a file and then check what is open: the account that owns the directory can put a
// link to another file there at any time. Without -a, grep leaves out comments in an old Chinese encoding, and it gives
// the last line an end also when it had none.
func withoutRule(w *website.WebServer, mark string, files []string) []step {
	kept := "/run/" + mark
	var out []step
	for _, f := range files {
		out = append(out, run(`sh -c 'umask 077; it=/proc/self/fd/3; [ -f %[2]s ] && exec 3<%[2]s && [ "$(readlink $it) $(stat -L -c %%h $it)" = "%[2]s 1" ] && grep -avF %[1]s $it >%[3]s && { [ -z "$(tail -c 1 $it)" ] || truncate -s -1 %[3]s; } && cat %[3]s >$it && rm %[3]s'`, mark, f, kept))
	}
	web := w.Exe
	if w.Container != "" {
		web = w.Engine + " exec " + w.Container + " " + w.Exe
	}
	switch {
	case w.Kind == "nginx":
		return append(out, run("%s -t -q -c %s", web, w.Conf), run("%s -s reload -c %s", web, w.Conf))
	case w.Container != "":
		return append(out, run("%s reload --config %s --adapter caddyfile", web, w.Conf))
	}
	return append(out, run("systemctl reload caddy"))
}

// insideNetworks are the networks whose visitors a web server passes on to a panel: private ones and tunnels. Those of the
// host itself and of its containers are not among them, because cloudflared and other web servers hand strangers on from
// there, and a container meets visitors over IPv6 with the address of its gateway.
func (h *Host) insideNetworks(w *website.WebServer) []string {
	var boxes []netip.Prefix
	for _, n := range h.Networks {
		if n.ofContainers() {
			boxes = append(boxes, n.Prefix)
		}
	}
	ofBoxes := func(p netip.Prefix) bool { return slices.ContainsFunc(boxes, p.Overlaps) }
	bridged := w.Container != "" && !slices.ContainsFunc(h.Containers, func(c HostContainer) bool { return c.Name == w.Container && c.NetworkMode == "host" })
	if bridged && len(boxes) == 0 {
		return nil
	}
	for _, b := range w.Believes {
		// Strangers say themselves which address they have.
		if p, err := netip.ParsePrefix(b); err == nil && (p.Bits() < 8 || bridged && ofBoxes(p)) {
			return nil
		}
	}
	var out []string
	var in []netip.Prefix
	add := func(p netip.Prefix) {
		if !ofBoxes(p) && !slices.ContainsFunc(in, func(o netip.Prefix) bool { return o.Bits() <= p.Bits() && o.Contains(p.Addr()) }) {
			in, out = append(in, p), append(out, p.String())
		}
	}
	for _, p := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"} {
		add(netip.MustParsePrefix(p))
	}
	for _, n := range h.Networks {
		add(n.Prefix)
	}
	for _, t := range h.Tunnels {
		if t.Active {
			for _, p := range t.networks() {
				add(p)
			}
		}
	}
	return out
}

// wayTo returns the command that brings a service behind a web server to the computer of its owner, and the address that
// it has there. They are empty when the audit does not know where the host reaches it.
func (h *Host) wayTo(f core.Finding) (command, address string) {
	port, _ := toInt(f.Evidence["service_port"])
	to, elsewhere := f.Evidence["service_address"].(string)
	if !elsewhere {
		to = h.listensAt(port)
	}
	if to == "" || port == 0 {
		return "", ""
	}
	if strings.Contains(to, ":") {
		to = "[" + strings.Trim(to, "[]") + "]"
	}
	here := port
	if port < 1024 { // for administrators only
		here += 8000
	}
	scheme, _, _ := strings.Cut(stringFromEvidence(f.Evidence, "upstream"), "://")
	if scheme != "https" {
		scheme = "http"
	}
	return h.sshCommand(fmt.Sprintf("-L %d:%s:%d", here, to, port)), fmt.Sprintf("%s://127.0.0.1:%d", scheme, here)
}

// routeElsewhere tells what to do about Traefik, and about a web server that the audit only knows from a file.
func (h *Host) routeElsewhere(f core.Finding) core.PlanNote {
	server, file := stringFromEvidence(f.Evidence, "proxy_kind"), stringFromEvidence(f.Evidence, "config_path")
	site := sanitizeParam(stringFromEvidence(f.Evidence, "host"))
	allow := h.insideNetworks(&website.WebServer{Kind: server})
	if server == "traefik" {
		return note("route_traefik", "url", site, "name", f.Asset.Name, "networks", strings.Join(allow, ", "))
	}
	return note("route_by_hand", "file", sanitizeParam(file), "url", site, "name", f.Asset.Name, "rule", ruleByHand(server, allow, nil))
}
