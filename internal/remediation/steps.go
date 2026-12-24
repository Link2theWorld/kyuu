package remediation

import (
	"fmt"
	"slices"
	"strings"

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
	return plan, nil
}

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

// step is one change to a host: a command, or a file with its content. Both need root.
type step struct {
	run     string
	file    string
	content string
}

func run(format string, args ...any) step { return step{run: fmt.Sprintf(format, args...)} }

func writeFile(path, content string) step { return step{file: path, content: content} }

// asRoot is the step for a shell that runs as root.
func (s step) asRoot() string {
	if s.file != "" {
		return fmt.Sprintf("printf '%%s' %s > %s", shellQuote(s.content), s.file)
	}
	return s.run
}

// command joins steps into one command, which stops at the first step that fails. Typed one by one, the steps after
// the first would be lost: a shell without bracketed paste hands them to the password prompt of sudo.
func (h *Host) command(steps []step) string {
	sudo := "sudo "
	if h.lacks("sudo") {
		sudo = "" // root is the one who logs in
	}
	lines := make([]string, 0, len(steps))
	for _, s := range steps {
		if s.file != "" {
			lines = append(lines, fmt.Sprintf("printf '%%s' %s | %stee %s >/dev/null", shellQuote(s.content), sudo, s.file))
		} else {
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

// applyGuarded is apply for a change that can cut off the person who makes it. The command first schedules undo, and
// changes nothing if that fails: whoever is cut off can log in again once undo has run. Confirm calls it off.
func (h *Host) applyGuarded(plan *core.RemediationPlan, name string, change, undo []step) {
	unit := "kyuu-undo-" + name
	back := make([]string, 0, len(undo))
	for _, s := range undo {
		back = append(back, s.asRoot())
	}
	schedule := run("systemd-run --quiet --collect --on-active=%dmin --unit=%s sh -c %s", core.UndoAfterMinutes, unit, shellQuote(strings.Join(back, "; ")))
	h.apply(plan, slices.Concat([]step{schedule}, change), undo)
	plan.Confirm = []string{h.command([]step{run("systemctl stop %s.timer", unit)})}
}
