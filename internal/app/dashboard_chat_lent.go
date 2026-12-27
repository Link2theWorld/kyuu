package app

import (
	"context"
	"path/filepath"
	"strconv"

	"github.com/Link2theWorld/kyuu/internal/agents"
	"github.com/Link2theWorld/kyuu/internal/codecopy"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/toolbridge"
)

// lent returns the tools that a specialist has besides its own. The agents ask permit before each call. red is the one of
// the team: a placeholder of another redactor would stand for another address.
func (r *chatRun) lent(role agents.AgentRole, red *llm.Redactor) []toolbridge.Tool {
	switch {
	case role == agents.RoleCode && r.code != nil:
		return append(r.code.Tools(), r.checkers...)
	case role == agents.RoleGuard:
		return append(r.guardTools(), r.edgeTools(red)...)
	case role == agents.RoleReport && r.c.cfg.Abuse != nil:
		return abuseTools(r.c.cfg.Abuse, red, r.lang, func() { r.letters = true })
	}
	return nil
}

// takesCode says whether the agents may read the folder of the chat. Only an AI that calls tools by itself gets far
// enough in a program.
func (r *chatRun) takesCode() bool {
	return r.folder != "" && r.ai != nil && llm.CanUseTools(r.ai.Client.Provider())
}

// planned leaves out the specialists who have nothing to work with.
func (r *chatRun) planned(d llm.ChatDecision, home dashboard.HomeResponse, done []agents.SpecialistTask) chatWork {
	work := plannedWork(d, home, done)
	if !r.takesCode() {
		work = work.without(agents.RoleCode)
	}
	if !r.guards() {
		work = work.without(agents.RoleGuard)
	}
	if r.c.cfg.Abuse == nil {
		work = work.without(agents.RoleReport)
	}
	for i := range work.tasks {
		if r.judged && work.tasks[i].Level != llm.LevelDeep {
			work.tasks[i].Level = llm.LevelJudge
		}
	}
	return work
}

// copyCode makes the copy that the agents read, and writes into the ledger that they did.
func (r *chatRun) copyCode(ctx context.Context) error {
	code, err := codecopy.Make(ctx, r.folder)
	if err != nil {
		return &dashboard.CodedError{Code: dashboard.CodeNoFolder, Err: err}
	}
	if r.c.cfg.Ledger != nil {
		if _, err := r.c.cfg.Ledger.Append("agent.code", firstNonEmpty(r.actor, "unknown"), filepath.Base(r.folder), map[string]string{
			"files": strconv.Itoa(code.Files), "left_out": strconv.Itoa(code.LeftOut), "masked_lines": strconv.Itoa(code.Masked), "ai": r.ai.Client.Provider(),
		}); err != nil {
			_ = code.Close()
			return err
		}
	}
	r.code, r.checkers = code, r.checkTools(ctx)
	return nil
}
