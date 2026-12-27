package app

import (
	"context"
	"errors"
	"path/filepath"

	"github.com/Link2theWorld/kyuu/internal/codecheck"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/toolbridge"
)

// maxCheckFindings is how many findings the agent reads. The most serious ones come first.
const maxCheckFindings = 60

// checkTools run the checkers of a CI job on the folder of the chat. They read the folder itself and not the copy for the
// AI, in which the keys are masked already. What they return names the place of a key, never the key.
func (r *chatRun) checkTools(ctx context.Context) []toolbridge.Tool {
	if codecheck.Available(ctx) != nil {
		return nil
	}
	runner := codecheck.New(filepath.Join(filepath.Dir(r.c.cfg.Config.Storage.DBPath), "codecheck"))
	none := map[string]any{"type": "object", "properties": map[string]any{}}
	return []toolbridge.Tool{{
		Name: "check_code", Act: core.ActLook, Schema: none,
		Description: "Runs Gitleaks (keys in the code), Semgrep (risky code) and Trivy (known problems in the dependencies) on the whole folder, without a network. Takes up to a few minutes.",
		Run: func(ctx context.Context, _ map[string]any) (any, error) {
			if !runner.Ready(ctx) {
				return nil, errors.New("the checkers are not downloaded yet, or their list of known problems is older than 7 days: call get_checkers once, which asks the person")
			}
			rep, err := runner.Run(ctx, r.folder)
			if err != nil {
				return nil, err
			}
			return checkAnswer(rep), nil
		},
	}, {
		Name: "get_checkers", Act: core.ActInstall, Schema: none,
		Description: "Downloads the checkers for check_code, or brings their list of known problems up to date. The person has to agree. Only after check_code asked for it. If the answer is no, go on without them and say so.",
		Run: func(ctx context.Context, _ map[string]any) (any, error) {
			if err := runner.Prepare(ctx, nil); err != nil {
				return nil, err
			}
			return map[string]any{"ready": true}, nil
		},
	}}
}

func checkAnswer(rep codecheck.Report) map[string]any {
	found := rep.Findings[:min(len(rep.Findings), maxCheckFindings)]
	list, failed := make([]map[string]any, 0, len(found)), make([]map[string]any, 0, len(rep.Failed))
	for _, f := range found {
		one := map[string]any{"tool": f.Tool, "rule": f.Rule, "title": f.Title, "file": f.File, "line": f.Line, "severity": f.Severity}
		if f.Package != "" {
			one["package"], one["installed"], one["fixed"] = f.Package, f.Installed, f.Fixed
		}
		list = append(list, one)
	}
	for _, f := range rep.Failed {
		failed = append(failed, map[string]any{"tool": f.Tool, "why": f.Reason})
	}
	out := map[string]any{"findings": list, "more_findings": rep.More + len(rep.Findings) - len(found), "checked_with": rep.Ran, "not_checked": failed}
	if !rep.KnownUntil.IsZero() {
		out["known_problems_until"] = rep.KnownUntil
	}
	return out
}
