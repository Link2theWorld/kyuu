package core

import (
	"fmt"
	"maps"
	"strings"
)

// RemediationPlan holds deterministic remediation template output (never LLM-generated commands).
type RemediationPlan struct {
	TemplateID string `json:"template_id" yaml:"template_id"`
	// Variant names the way the template fixes this host, such as "ufw" or "compose".
	Variant string            `json:"variant,omitempty" yaml:"variant,omitempty"`
	Params  map[string]string `json:"params,omitempty" yaml:"params,omitempty"`
	// Before lists what to do or check first. A plan without Commands says here what is missing.
	Before []PlanNote `json:"before,omitempty" yaml:"before,omitempty"`
	// Commands apply the fix, in order, on the host of the finding.
	Commands []string `json:"commands,omitempty" yaml:"commands,omitempty"`
	// Confirm keeps the fix. It is set when Commands could cut off the person who runs them: the fix then
	// undoes itself after UndoAfterMinutes, or when the host restarts, unless Confirm runs.
	Confirm []string `json:"confirm,omitempty" yaml:"confirm,omitempty"`
	// After says how to go on once the fix is in place.
	After []PlanNote `json:"after,omitempty" yaml:"after,omitempty"`
	// Undo restores the state before Commands.
	Undo []string `json:"undo,omitempty" yaml:"undo,omitempty"`
	// Tried says on which systems the fix lab ran the commands.
	Tried []PlanNote `json:"tried,omitempty" yaml:"tried,omitempty"`
	Notes string     `json:"notes,omitempty" yaml:"notes,omitempty"`
}

// UndoAfterMinutes is how long a fix with Confirm stays in place without it.
const UndoAfterMinutes = 10

// PlanNote is one sentence of a plan. Code and Args identify it for a translation of Text.
type PlanNote struct {
	Code string            `json:"code" yaml:"code"`
	Args map[string]string `json:"args,omitempty" yaml:"args,omitempty"`
	Text string            `json:"text" yaml:"text"`
}

// PlanPart is a part of a plan: sentences to read or commands to run.
type PlanPart struct {
	Kind     PlanPartKind
	Notes    []PlanNote
	Commands []string
}

// PlanPartKind tells the parts of a plan apart.
type PlanPartKind string

const (
	PlanBefore  PlanPartKind = "before"
	PlanFix     PlanPartKind = "fix"
	PlanConfirm PlanPartKind = "confirm"
	PlanAfter   PlanPartKind = "after"
	PlanUndo    PlanPartKind = "undo"
)

// Label is the heading of the part in a report.
func (k PlanPartKind) Label() string {
	switch k {
	case PlanBefore:
		return "First"
	case PlanFix:
		return "Fix"
	case PlanConfirm:
		return fmt.Sprintf("Keep the change · undone after %d min or at a restart otherwise", UndoAfterMinutes)
	case PlanAfter:
		return "Afterwards"
	case PlanUndo:
		return "Undo"
	}
	return string(k)
}

// Empty reports whether the plan has nothing to show.
func (p RemediationPlan) Empty() bool {
	return p.TemplateID == "" && p.Notes == "" && len(p.Before) == 0 && len(p.Commands) == 0
}

// Parts returns the parts of the plan that are set, in the order they are read.
func (p RemediationPlan) Parts() []PlanPart {
	var out []PlanPart
	for _, part := range []PlanPart{
		{Kind: PlanBefore, Notes: p.Before},
		{Kind: PlanFix, Notes: p.Tried, Commands: p.Commands},
		{Kind: PlanConfirm, Commands: p.Confirm},
		{Kind: PlanAfter, Notes: p.After},
		{Kind: PlanUndo, Commands: p.Undo},
	} {
		if len(part.Notes) > 0 || len(part.Commands) > 0 {
			out = append(out, part)
		}
	}
	return out
}

// Markdown renders the plan for an issue or a ticket.
func (p RemediationPlan) Markdown() string {
	var b strings.Builder
	if p.TemplateID != "" {
		fmt.Fprintf(&b, "Template: `%s`\n\n", p.TemplateID)
	}
	parts := p.Parts()
	for i, part := range parts {
		if i > 0 {
			b.WriteString("\n")
		}
		if len(parts) > 1 {
			fmt.Fprintf(&b, "### %s\n\n", part.Kind.Label())
		}
		for _, n := range part.Notes {
			b.WriteString("- " + n.Text + "\n")
		}
		if len(part.Commands) > 0 {
			b.WriteString("```sh\n" + strings.Join(part.Commands, "\n") + "\n```\n")
		}
	}
	if p.Notes != "" {
		b.WriteString("\n" + p.Notes + "\n")
	}
	return b.String()
}

// Map returns a copy of the plan with command applied to every command and text to every sentence.
func (p RemediationPlan) Map(command, text func(string) string) RemediationPlan {
	out := p
	out.Params = maps.Clone(p.Params)
	each := func(in []string, fn func(string) string) []string {
		var res []string
		for _, s := range in {
			res = append(res, fn(s))
		}
		return res
	}
	out.Commands = each(p.Commands, command)
	out.Confirm = each(p.Confirm, command)
	out.Undo = each(p.Undo, command)
	notes := func(in []PlanNote) []PlanNote {
		var res []PlanNote
		for _, n := range in {
			res = append(res, PlanNote{Code: n.Code, Args: maps.Clone(n.Args), Text: text(n.Text)})
		}
		return res
	}
	out.Before, out.Tried, out.After = notes(p.Before), notes(p.Tried), notes(p.After)
	out.Notes = text(p.Notes)
	return out
}

// Clone returns a deep copy of the plan.
func (p RemediationPlan) Clone() RemediationPlan {
	same := func(s string) string { return s }
	return p.Map(same, same)
}
