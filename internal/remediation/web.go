package remediation

import (
	_ "embed"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/website"
)

var (
	//go:embed scripts/nginx-file.sh
	nginxFile string
	//go:embed scripts/nginx-version.sh
	nginxVersion string
)

// Whoever wrote the settings of a web server chose these values. One that looks different goes into no command.
var (
	plainListen  = regexp.MustCompile(`^(([0-9.]+|\[[0-9a-fA-F:.]+\]):)?[0-9]+$`)
	plainSetting = regexp.MustCompile(`^ssl_[a-z_]+( [A-Za-z0-9._:-]+)+$`)
)

func withheld(notes ...core.PlanNote) core.RemediationPlan {
	return core.RemediationPlan{Before: notes}
}

// webServer returns the web server that a finding is about, or nil when the audit did not read its settings.
func (h *Host) webServer(f core.Finding) *website.WebServer {
	conf, box := stringFromEvidence(f.Evidence, "main_config_path"), stringFromEvidence(f.Evidence, "container")
	i := slices.IndexFunc(h.WebServers, func(w website.WebServer) bool { return w.Conf == conf && w.Container == box })
	if i < 0 {
		return nil
	}
	return &h.WebServers[i]
}

func nameOf(w *website.WebServer) string {
	if w.Container != "" {
		return w.Container
	}
	return w.Kind
}

// othersChange returns the note for a web server of the host that is not only in the hands of root. A command that runs it
// as root would run what somebody else put there.
func othersChange(w *website.WebServer) core.PlanNote {
	return note("web_others", "name", nameOf(w), "paths", strings.Join(w.Others, ", "))
}

// ownNginxFile returns the arguments of nginx-file.sh behind the first one.
func ownNginxFile(w *website.WebServer, name, content, certificate string) []string {
	return []string{w.Engine, w.Container, w.Exe, w.Conf, w.Include + "/" + name, content, certificate}
}

func variantOf(w *website.WebServer, variant string) string {
	if w.Container != "" {
		return variant + "_container"
	}
	return variant
}

// renderRejectBareIPTLS gives nginx a website for the visitors who name none. It ends the connection before they get a
// certificate, or, where nginx cannot do that yet, shows them one without a name.
func renderRejectBareIPTLS(h *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	port := stringFromEvidence(f.Evidence, "port")
	w := h.webServer(f)
	if w == nil {
		return withheld(note("default_by_hand", "port", port))
	}
	listen := sliceFromEvidence(f.Evidence, "listen")
	at := slices.DeleteFunc(slices.Clone(w.TLS), func(a website.TLSAddress) bool { return !slices.Contains(listen, a.Listen) })
	if len(at) == 0 || !plainPath(w.Include) || !plainPath(w.Exe) || !plainPath(w.Conf) || w.Container != "" && len(w.Others) > 0 {
		return withheld(note("default_by_hand", "port", port))
	}
	if len(w.Others) > 0 {
		return withheld(othersChange(w))
	}
	if !w.Rejects && w.Container != "" {
		return withheld(note("nginx_too_old", "name", w.Container))
	}
	var wildcards, sites []string
	bySettings := map[string][]string{}
	for _, a := range at {
		file, line, names := a.File, strconv.Itoa(a.Line), strings.Join(a.Certificate, ", ")
		chosen := note("default_chosen", "file", file, "line", line)
		single := slices.DeleteFunc(a.Lone(), func(n string) bool { return strings.HasPrefix(n, "*") })
		switch {
		case a.TurnsAway && w.Rejects:
			return withheld(note("default_turns_away", "file", file, "line", line, "names", names))
		case a.TurnsAway:
			both := path.Dir(w.Conf) + "/default.pem"
			return withheld(note("default_certificate", "file", file, "line", line, "names", names, "certificate", both, "command", h.command([]step{run(
				"openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=default.invalid -keyout %[1]s -out %[1]s", both)})))
		case a.Unnamed:
			plan := withheld(note("default_unnamed", "file", file, "line", line, "names", names))
			if a.Chosen {
				plan.Before = append(plan.Before, chosen)
			}
			return plan
		case a.Chosen:
			return withheld(chosen)
		case len(single) > 0:
			return withheld(note("default_lone", "file", file, "line", line, "lone", strings.Join(single, ", ")))
		case !plainListen.MatchString(a.Listen) || slices.ContainsFunc(a.Settings, func(s string) bool { return !plainSetting.MatchString(s) }):
			return withheld(note("default_by_hand", "port", port))
		}
		var settings string
		for _, s := range a.Settings {
			settings += "    " + s + ";\n"
		}
		bySettings[settings] = append(bySettings[settings],
			fmt.Sprintf("    listen %s;\n", strings.Join(slices.Concat([]string{a.Listen, "ssl"}, a.Options, []string{"default_server"}), " ")))
		for _, n := range a.Lone() {
			if !slices.Contains(wildcards, n) {
				wildcards = append(wildcards, n)
			}
		}
		for _, n := range a.Names {
			if !slices.Contains(sites, n) {
				sites = append(sites, n)
			}
		}
	}
	plan := core.RemediationPlan{Variant: variantOf(w, "reject")}
	certificate, end := "", "    ssl_reject_handshake on;\n"
	if !w.Rejects {
		plan.Variant = "certificate"
		certificate = path.Dir(w.Conf) + "/kyuu-default.pem"
		end = "    ssl_certificate " + certificate + ";\n    ssl_certificate_key " + certificate + ";\n"
	}
	content := "# Added by KYUU: visitors who name no website of this server see no certificate of one.\n"
	// The versions of TLS and the memory of its sessions are those of this website for all the others on the address.
	for _, settings := range slices.Sorted(maps.Keys(bySettings)) {
		content += "server {\n" + strings.Join(bySettings[settings], "") + "    server_name default.invalid;\n" + settings + end + "    return 444;\n}\n"
	}
	if len(wildcards) > 0 {
		plan.Before = append(plan.Before, note("default_wildcard", "wildcards", strings.Join(wildcards, ", "), "names", strings.Join(sites, ", ")))
	}
	args := ownNginxFile(w, "kyuu-default.conf", content, certificate)
	h.apply(&plan, []step{script(nginxFile, append([]string{"add"}, args...)...)}, []step{script(nginxFile, append([]string{"remove"}, args...)...)})
	plan.After = []core.PlanNote{note("default_by_address")}
	return plan
}

func plainPath(p string) bool { return composePathParam.MatchString(p) && !strings.Contains(p, "..") }

// renderRefuseScripts names the line that has a website refuse scripts from a directory for uploads. A shop can have a
// rule of its own that lets one of them through, so its owner puts the line there.
func renderRefuseScripts(f core.Finding, _ map[string]string) (core.RemediationPlan, error) {
	plan := core.RemediationPlan{TemplateID: TemplateProxyRefuseScripts}
	had := map[string]bool{}
	for _, site := range mapsFromEvidence(f.Evidence, "websites") {
		str := func(key string) string { return fmt.Sprint(site[key]) }
		n := note("scripts_refuse", "url", str("url"), "file", str("config_path"), "line", str("line"), "rule", str("rule"))
		if str("rule") == "" || str("config_path") == "" {
			n = note("scripts_by_hand", "url", str("url"), "path", str("path"))
		}
		if key := n.Text; !had[key] {
			had[key] = true
			plan.Before = append(plan.Before, n)
		}
	}
	plan.After = []core.PlanNote{note("scripts_check")}
	return plan, nil
}

// renderHideVersion makes a web server leave its version out of its answers.
func renderHideVersion(h *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	w := h.webServer(f)
	if w == nil {
		return withheld(note("services_unread"))
	}
	if w.Container == "" && len(w.Others) > 0 {
		return withheld(othersChange(w))
	}
	if w.Kind == "apache" {
		return h.hideApacheVersion(w)
	}
	byHand := withheld(note("version_by_hand", "name", nameOf(w), "rule", "server_tokens off;"))
	plan := core.RemediationPlan{Variant: variantOf(w, "nginx")}
	if !plainPath(w.Exe) || !plainPath(w.Conf) || len(w.Others) > 0 {
		return byHand
	}
	if len(w.VersionLines) > 0 {
		args := []string{w.Engine, w.Container, w.Exe, w.Conf}
		for _, l := range w.VersionLines {
			if !plainPath(l.File) || !l.Alone || l.Value != "on" && l.Value != "build" {
				return byHand
			}
			args = append(args, fmt.Sprintf("%d:%s:%s", l.Line, l.Value, l.File))
		}
		plan.Variant = variantOf(w, "nginx_line")
		h.apply(&plan, []step{script(nginxVersion, append([]string{"change"}, args...)...)}, []step{script(nginxVersion, append([]string{"undo"}, args...)...)})
		return plan
	}
	if !plainPath(w.Include) {
		return byHand
	}
	args := ownNginxFile(w, "kyuu-version.conf", "# Added by KYUU: the answers of nginx do not carry its version.\nserver_tokens off;\n", "")
	h.apply(&plan, []step{script(nginxFile, append([]string{"add"}, args...)...)}, []step{script(nginxFile, append([]string{"remove"}, args...)...)})
	return plan
}

func (h *Host) hideApacheVersion(w *website.WebServer) core.RemediationPlan {
	plan := core.RemediationPlan{Variant: "apache"}
	// Apache takes the last value, and reads the files in the order of their names.
	_, change, undo, unit := ownApacheFile(w, "zz-kyuu-version.conf", "# Added by KYUU: the answers of Apache do not carry its version.\nServerTokens Prod\n")
	if unit == "" {
		return withheld(note("version_by_hand", "name", nameOf(w), "rule", "ServerTokens Prod"))
	}
	h.apply(&plan, change, undo)
	return plan
}

// ownApacheFile returns the steps that give Apache a file with more settings, and those that take it away again. check
// ends the command when Apache does not accept its settings as they are. unit is the service, or "" for an Apache that
// is not that of the distribution.
func ownApacheFile(w *website.WebServer, name, content string) (check, change, undo []step, unit string) {
	file, program := "/etc/apache2/conf-enabled/"+name, "apache2ctl"
	switch {
	case w.Container == "" && w.Conf == "/etc/apache2/apache2.conf":
		unit = "apache2"
	case w.Container == "" && w.Conf == "/etc/httpd/conf/httpd.conf":
		file, program, unit = "/etc/httpd/conf.d/"+name, "httpd", "httpd"
	default:
		return nil, nil, nil, ""
	}
	return []step{run("sh -c '%[1]s -t 2>/dev/null || { %[1]s -t; exit 1; }'", program)}, []step{
		writeFile(file, content),
		run("sh -c '%[1]s -t 2>/dev/null || { rm %[2]s; %[1]s -t; exit 1; }'", program, file),
		run("systemctl reload %s", unit),
	}, []step{run("rm -f %s", file), run("systemctl reload %s", unit)}, unit
}
