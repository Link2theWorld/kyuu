package remediation

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// hostTemplate is a template that writes its fix for one host.
type hostTemplate struct {
	id     string
	render func(h *Host, f core.Finding, params map[string]string) core.RemediationPlan
}

func (t hostTemplate) ID() string { return t.id }

// Render has no host to write commands for, so the plan holds none.
func (t hostTemplate) Render(f core.Finding, params map[string]string) (core.RemediationPlan, error) {
	return t.RenderForHost(nil, f, params)
}

// RenderForHost renders the fix for h, which is nil when the audit had no access to the host.
func (t hostTemplate) RenderForHost(h *Host, f core.Finding, params map[string]string) (core.RemediationPlan, error) {
	if h == nil {
		return core.RemediationPlan{TemplateID: t.id, Before: []core.PlanNote{note("no_access")}}, nil
	}
	plan := t.render(h, f, cleanParams(f, params))
	plan.TemplateID = t.id
	for i, n := range plan.Before {
		if n.Code == "need_systemd" && h.Init == "" && !h.Windows { // not read, so it may run systemd
			plan.Before[i] = note("services_unread")
			if h.OldCollector {
				plan.Before[i] = note("old_collector")
			}
		}
	}
	if len(plan.Commands) > 0 {
		if h.Windows {
			plan.Before = append(plan.Before, note("win_admin"))
		}
		if on := tested()[plan.TemplateID][plan.Variant]; slices.Contains(on, h.System()) {
			plan.Tried = []core.PlanNote{note("tried", "systems", strings.Join(on, ", "))}
		} else {
			plan.Tried = []core.PlanNote{note("not_tried", "system", h.System())}
		}
	}
	return plan, nil
}

//go:embed tested.json
var testedJSON []byte

// tested returns the systems on which the fix lab tried the variants of a template. internal/fixlab writes the file.
var tested = sync.OnceValue(func() (systems map[string]map[string][]string) {
	if err := json.Unmarshal(testedJSON, &systems); err != nil {
		panic(err)
	}
	return systems
})

// hostRenderer is implemented by templates that write their fix for one host.
type hostRenderer interface {
	RenderForHost(h *Host, f core.Finding, params map[string]string) (core.RemediationPlan, error)
}

func cleanParams(f core.Finding, params map[string]string) map[string]string {
	merged := DefaultParamsForFinding(f)
	for k, v := range params {
		if strings.TrimSpace(v) != "" {
			merged[k] = v
		}
	}
	for k, v := range merged {
		merged[k] = sanitizeParam(v)
	}
	return merged
}

// step is one change to a host: a command, or a file with its content. Both need root, unless as names an account.
type step struct {
	run     string
	as      string // account that runs it, in a shell
	file    string
	content string
}

func run(format string, args ...any) step { return step{run: fmt.Sprintf(format, args...)} }

// runAs is a line for the shell of an account.
func runAs(account, line string) step {
	if account == "root" {
		return step{run: "sh -c " + shellQuote(line)}
	}
	return step{as: account, run: line}
}

func writeFile(path, content string) step { return step{file: path, content: content} }

// command joins steps into one command, which stops at the first step that fails. Typed one by one, the steps after
// the first would be lost: a shell without bracketed paste hands them to the password prompt of sudo.
func (h *Host) command(steps []step) string {
	sudo := cmp.Or(h.sudo, "sudo") + " "
	if h.lacks("sudo") {
		sudo = "" // root is the one who logs in
	}
	lines := make([]string, 0, len(steps))
	for _, s := range steps {
		switch {
		case s.file != "":
			lines = append(lines, fmt.Sprintf("printf '%%s' %s | %stee %s >/dev/null", shellQuote(s.content), sudo, s.file))
		case s.as != "" && sudo == "":
			lines = append(lines, fmt.Sprintf("runuser -s /bin/sh -c %s %s", shellQuote(s.run), s.as))
		case s.as != "":
			lines = append(lines, fmt.Sprintf("%s-u %s sh -c %s", sudo, s.as, shellQuote(s.run)))
		default:
			lines = append(lines, sudo+s.run)
		}
	}
	return strings.Join(lines, " &&\n  ")
}

// apply puts change into the plan, with the command that undoes it.
func (h *Host) apply(plan *core.RemediationPlan, change, undo []step) {
	plan.Commands = []string{h.command(change)}
	if len(undo) > 0 {
		plan.Undo = []string{h.command(undo)}
	}
}

// applyGuarded is apply for a change that can cut off the person who makes it. The command first installs a service
// that runs undo after a while or when the host restarts, and changes nothing if that fails: whoever is cut off can
// log in again then. Confirm removes the service. undo must not need a shell, and name has to differ from the names of
// other changes that may wait for a confirmation at the same time. When the host starts, undo waits for the services in after.
func (h *Host) applyGuarded(plan *core.RemediationPlan, name string, change, undo []step, after ...string) {
	unit := undoPrefix + name
	file := unitFile(unit)
	var back strings.Builder
	for _, s := range undo {
		// With the dash, the steps after one that fails still run. systemd before 240 wants a path in front.
		fmt.Fprintf(&back, "ExecStart=-/usr/bin/env %s\n", strings.ReplaceAll(s.run, "%", "%%"))
	}
	guard := []step{
		writeFile(file, fmt.Sprintf(`[Unit]
Description=KYUU: undo a change that nobody confirmed
After=%s

[Service]
Type=oneshot
%sExecStart=/usr/bin/env systemctl disable --quiet %s
ExecStart=/usr/bin/env rm %s

[Install]
WantedBy=multi-user.target
`, strings.Join(append([]string{"ufw.service", "firewalld.service"}, after...), " "), back.String(), unit, file)),
		run("systemctl enable --quiet %s", unit),
		run("systemd-run --quiet --on-active=%dmin --unit=%s.service", core.UndoAfterMinutes, unit),
	}
	h.apply(plan, slices.Concat(guard, change), undo)
	plan.Confirm = []string{h.confirm(unit)}
}

const undoPrefix = "kyuu-undo-"

func unitFile(unit string) string { return "/etc/systemd/system/" + unit + ".service" }

// confirm removes the service that undoes a change.
func (h *Host) confirm(unit string) string {
	return h.command([]step{
		run("systemctl stop %s.timer", unit), run("systemctl disable --quiet %s", unit), run("rm %s", unitFile(unit)),
	})
}

var undoUnit = regexp.MustCompile(`^/etc/systemd/system/(` + undoPrefix + `[A-Za-z0-9_.-]+)\.service$`)

// Unconfirmed returns the services on the host that undo a change unless somebody confirms it.
func (h *Host) Unconfirmed() []string {
	var units []string
	for _, p := range h.Paths {
		if m := undoUnit.FindStringSubmatch(p); m != nil {
			units = append(units, m[1])
		}
	}
	return units
}

// renderKeepChange confirms a change that an earlier plan made.
func renderKeepChange(h *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	unit := stringFromEvidence(f.Evidence, "unit")
	if !slices.Contains(h.Unconfirmed(), unit) {
		return core.RemediationPlan{}
	}
	return core.RemediationPlan{Before: []core.PlanNote{note("log_in_again")}, Commands: []string{h.confirm(unit)}}
}
