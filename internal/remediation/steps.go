package remediation

import (
	"fmt"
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

// asUser is the step as an administrator types it.
func (s step) asUser() string {
	if s.file != "" {
		return fmt.Sprintf("printf '%%s' %s | sudo tee %s >/dev/null", shellQuote(s.content), s.file)
	}
	return "sudo " + s.run
}

// asRoot is the step for a shell that already runs as root.
func (s step) asRoot() string {
	if s.file != "" {
		return fmt.Sprintf("printf '%%s' %s > %s", shellQuote(s.content), s.file)
	}
	return s.run
}

// commands returns one command per step.
func commands(steps []step) []string {
	out := make([]string, 0, len(steps))
	for _, s := range steps {
		out = append(out, s.asUser())
	}
	return out
}

// guarded returns change as one command that first schedules undo, and the command that calls the schedule
// off. The change stops at the first step that fails, so nothing is changed without a way back: a person who
// is cut off can log in again once undo has run.
func guarded(name string, change, undo []step) (command, confirm string) {
	unit := "kyuu-undo-" + name
	back := make([]string, 0, len(undo))
	for _, s := range undo {
		back = append(back, s.asRoot())
	}
	schedule := run("systemd-run --quiet --collect --on-active=%dmin --unit=%s sh -c %s", core.UndoAfterMinutes, unit, shellQuote(strings.Join(back, "; ")))
	return strings.Join(commands(append([]step{schedule}, change...)), " &&\n  "), "sudo systemctl stop " + unit + ".timer"
}
