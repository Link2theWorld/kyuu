package dashboard

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
)

const (
	maxRepaired    = 50
	maxIgnoredOnce = 100
)

// Reasons to ignore an alert.
const (
	ignoreMeant = "meant" // it is as the person wants it: kyuu show --accept, which always ends
	ignoreFalse = "false" // it is no problem: kyuu show --allowlist
)

// ignored reports whether a person ignores the finding now. The audits reopen one whose time is over.
func (s *Server) ignored(f core.Finding) bool {
	return f.Status.IsSuppressed() && (f.ExpiresAt == nil || f.ExpiresAt.After(s.now()))
}

// isAlert reports whether the page shows a finding of this severity.
func isAlert(f core.Finding) bool {
	return f.Severity != core.RiskPass && f.Severity != core.RiskNA && f.Severity != core.RiskRecon
}

func (s *Server) ignoredAlerts(findings []core.Finding) []HomePast {
	out := []HomePast{}
	for _, f := range core.RankFindings(slices.Clone(findings)) {
		if !s.ignored(f) || !isAlert(f) {
			continue
		}
		p := HomePast{HomeAlert: s.homeAlert(f), False: f.Status == core.StatusAllowlisted}
		if f.ExpiresAt != nil {
			p.Until = timeOrNone(*f.ExpiresAt)
		}
		out = append(out, p)
	}
	return out
}

// repairedAlerts returns what the audits found last and then no longer, the newest first.
func (s *Server) repairedAlerts(findings []core.Finding) []HomePast {
	var gone []core.Finding
	for _, f := range findings {
		if f.Status == core.StatusFixed && !f.Live() && f.RuleID != zerotrust.RuleUnconfirmedChange && isAlert(f) {
			gone = append(gone, f)
		}
	}
	slices.SortStableFunc(gone, func(a, b core.Finding) int { return b.LastSeenAt.Compare(a.LastSeenAt) })
	out := []HomePast{}
	for _, f := range gone[:min(len(gone), maxRepaired)] {
		a := s.homeAlert(f)
		// Its commands are over.
		a.Before, a.Commands, a.Tried, a.Confirm, a.After, a.Undo, a.Again = nil, []string{}, nil, nil, nil, nil, nil
		out = append(out, HomePast{HomeAlert: a})
	}
	return out
}

// handleAPIAlerts serves POST /api/v1/alerts/ignore and /api/v1/alerts/restore. They do and record what kyuu show --accept
// and --allowlist do.
func (s *Server) handleAPIAlerts(w http.ResponseWriter, r *http.Request) {
	if !s.allowMutation(w, r) {
		return
	}
	verb := strings.TrimPrefix(r.URL.Path, "/api/v1/alerts/")
	if verb != "ignore" && verb != "restore" {
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	var req struct {
		IDs    []string `json:"ids"`
		Reason string   `json:"reason"`
		Days   int      `json:"days"` // 0: until somebody restores it
	}
	if err := decodeOptionalJSONBody(w, r, &req); err != nil {
		s.writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	action, status, until := "finding.restore", core.StatusNew, (*time.Time)(nil)
	if verb == "ignore" {
		switch req.Reason {
		case ignoreMeant:
			action, status = "finding.accept", core.StatusAccepted
		case ignoreFalse:
			action, status = "finding.allowlist", core.StatusAllowlisted
		default:
			s.writeJSONError(w, http.StatusBadRequest, "Unknown reason")
			return
		}
		if req.Days != 7 && req.Days != 30 && (req.Days != 0 || req.Reason != ignoreFalse) {
			s.writeJSONError(w, http.StatusBadRequest, "Ignore it for 7 or 30 days, or a false alarm for good")
			return
		}
		if req.Days > 0 {
			at := s.now().AddDate(0, 0, req.Days).UTC()
			until = &at
		}
	}
	if len(req.IDs) == 0 || len(req.IDs) > maxIgnoredOnce {
		s.writeJSONError(w, http.StatusBadRequest, "No alerts, or too many")
		return
	}
	found := make([]*core.Finding, 0, len(req.IDs))
	for _, id := range req.IDs {
		f, err := s.cfg.Store.GetFinding(r.Context(), id)
		switch {
		case errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrAmbiguousShortID):
			s.writeCodedError(w, http.StatusNotFound, &CodedError{Code: CodeNoAlert, Err: err})
			return
		case err != nil:
			s.writeJSONError(w, http.StatusInternalServerError, s.bundle.msg(KeyErrorLoadFailed))
			return
		case f.Status == core.StatusFixed || (verb == "restore") != s.ignored(*f):
			s.writeCodedError(w, http.StatusConflict, &CodedError{Code: CodeHandled, Err: errors.New("the alert changed meanwhile")})
			return
		}
		found = append(found, f)
	}
	for _, f := range found {
		detail := map[string]string{"fingerprint": f.Fingerprint, "rule_id": f.RuleID}
		if until != nil {
			detail["expires_at"] = until.Format(time.RFC3339)
		}
		if err := s.recordConsoleLedger(action, f.ShortID(), requestAuditActor(r), detail); err != nil {
			s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
			return
		}
		if err := s.cfg.Store.TransitionFindingStatus(r.Context(), f.Fingerprint, status, until); err != nil {
			s.writeCodedError(w, http.StatusInternalServerError, err)
			return
		}
	}
	s.writeHomeAfterChange(w, r)
}
