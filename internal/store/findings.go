package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// FindingFilter specifies optional query filters for ListFindings.
type FindingFilter struct {
	Statuses   []core.FindingStatus
	TargetHost string
	Scope      core.AssetScope
	Module     string
	ActiveOnly bool
	// SeenByRun leaves out the findings that only runs of other kinds saw.
	SeenByRun string
}

// ReopenExpiredFindings transitions any 'accepted' or 'allowlisted' findings whose expires_at <= now
// back to 'new' (and clears expires_at), returning the count of reopened findings.
func (s *Store) ReopenExpiredFindings(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	n, err := reopenExpiredFindingsTx(ctx, tx, now)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}

func reopenExpiredFindingsTx(ctx context.Context, tx *sql.Tx, now time.Time) (int64, error) {
	nowStr := formatTime(now)
	res, err := tx.ExecContext(ctx, `
UPDATE findings
SET status = ?, expires_at = NULL
WHERE status IN (?, ?)
  AND expires_at IS NOT NULL
  AND expires_at != ''
  AND expires_at <= ?`,
		string(core.StatusNew),
		string(core.StatusAccepted),
		string(core.StatusAllowlisted),
		nowStr,
	)
	if err != nil {
		return 0, err
	}
	affected, _ := res.RowsAffected()
	return affected, nil
}

// UpsertScanFindings reconciles the findings observed during an audit scan against stored state:
//  1. Auto-reopens expired 'accepted' / 'allowlisted' findings as of scanTime.
//  2. Sanitizes all Evidence maps so plaintext secrets never enter SQLite.
//  3. New findings start as 'new'; unseen active findings ('new', 'notified', 'ticketed', 'regressed') become 'fixed';
//     re-appearing 'fixed' findings transition to 'regressed'; 'notified' and 'ticketed' are preserved;
//     unexpired 'accepted' and 'allowlisted' suppressions remain intact, unless the finding got worse.
func (s *Store) UpsertScanFindings(ctx context.Context, observed []core.Finding, scanTime time.Time) ([]core.Finding, error) {
	return s.UpsertPartialScanFindings(ctx, observed, scanTime, nil)
}

// UpsertPartialScanFindings is UpsertScanFindings for a scan that did not reach every source: an
// unseen active finding for which keep returns true keeps its status instead of becoming 'fixed'.
// A nil keep behaves like UpsertScanFindings.
func (s *Store) UpsertPartialScanFindings(ctx context.Context, observed []core.Finding, scanTime time.Time, keep func(core.Finding) bool) ([]core.Finding, error) {
	run := Run{Time: scanTime}
	if keep != nil {
		run.Keep = func(f core.Finding, _ time.Time) bool { return keep(f) }
	}
	return s.UpsertRunFindings(ctx, observed, run)
}

// UpsertRunFindings is UpsertScanFindings for the findings of run. An unseen active finding that run cannot tell
// about keeps its status.
func (s *Store) UpsertRunFindings(ctx context.Context, observed []core.Finding, run Run) ([]core.Finding, error) {
	if run.Time.IsZero() {
		run.Time = time.Now()
	}
	run.Time = run.Time.UTC()
	scanTime := run.Time

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	// Step 1: Auto-reopen expired accepted / allowlisted findings before reconciling scan presence.
	if _, err := reopenExpiredFindingsTx(ctx, tx, scanTime); err != nil {
		return nil, err
	}

	existingByFP, err := loadAllFindingsMapTx(ctx, tx)
	if err != nil {
		return nil, err
	}
	seenBy, err := loadSeenByTx(ctx, tx)
	if err != nil {
		return nil, err
	}

	observed = slices.Clone(observed)
	seenFPs := make(map[string]bool, len(observed))
	for i := range observed {
		seenFPs[observed[i].EnsureFingerprint("")] = true
	}
	predecessors := run.predecessors(existingByFP, seenFPs, seenBy)
	succeeded := make(map[subject]bool)
	result := make([]core.Finding, 0, len(observed))

	// Step 2: Upsert observed findings with exact lifecycle transitions.
	for _, raw := range observed {
		f := raw
		f.Evidence = core.SanitizeEvidence(f.Evidence)
		if f.Asset.Scope == "" {
			f.Asset.Scope = core.AssetScopeHost
		}

		prev, exists := existingByFP[f.Fingerprint]
		if old := predecessors[subjectOf(f)]; !exists && len(old) > 0 {
			prev, exists = merged(old), true
			succeeded[subjectOf(f)] = true
		}
		if !exists {
			if f.Status == core.StatusAccepted && (f.ExpiresAt == nil || f.ExpiresAt.IsZero()) {
				return nil, ErrExpiryRequired
			}
			if !f.Status.Valid() {
				f.Status = core.StatusNew
			}
			if f.FirstSeenAt.IsZero() {
				f.FirstSeenAt = scanTime
			} else {
				f.FirstSeenAt = f.FirstSeenAt.UTC()
			}
			f.LastSeenAt = scanTime
		} else {
			f.FirstSeenAt = prev.FirstSeenAt
			f.LastSeenAt = scanTime
			if f.TicketURL == "" {
				f.TicketURL = prev.TicketURL
			}
			if f.AIExplanation == "" && !run.Recalled {
				f.AIExplanation = prev.AIExplanation
			}

			switch prev.Status {
			case core.StatusFixed:
				f.Status = core.StatusRegressed
				f.ExpiresAt = nil
			case core.StatusNotified:
				f.Status = core.StatusNotified
				if worse(f, prev) && anotherHole(f, prev) || fixCame(f, prev) {
					f.Status = core.StatusNew
				}
				f.ExpiresAt = nil
			case core.StatusTicketed:
				f.Status = core.StatusTicketed
				f.ExpiresAt = nil
			case core.StatusRegressed:
				f.Status = core.StatusRegressed
				f.ExpiresAt = nil
			case core.StatusAccepted, core.StatusAllowlisted:
				// Unexpired suppression (expired ones were reopened in Step 1). The row keeps the severity that was
				// accepted, so that a finding that only comes back to it stays accepted.
				if worse(f, prev) || fixCame(f, prev) {
					f.Status = core.StatusNew
					f.ExpiresAt = nil
					break
				}
				f.Status = prev.Status
				f.ExpiresAt = prev.ExpiresAt
				f.Severity = prev.Severity
			default:
				f.Status = core.StatusNew
				f.ExpiresAt = nil
			}
		}

		if err := upsertFindingRowTx(ctx, tx, f); err != nil {
			return nil, err
		}
		if err := recordSeenTx(ctx, tx, f, run); err != nil {
			return nil, err
		}
		result = append(result, f)
	}

	// Step 3: Mark unseen active findings as 'fixed', except those run cannot tell about.
	for fp, prev := range existingByFP {
		active := prev.Status.IsActive()
		if seenFPs[fp] || !active && !succeeded[subjectOf(prev)] || !run.decides(prev, seenBy[fp]) {
			continue
		}
		switch {
		case run.outdated(seenBy[fp]) || active && run.Dropped != nil && run.Dropped(prev): // nobody fixed it
			_, err = tx.ExecContext(ctx, `DELETE FROM findings WHERE fingerprint = ?`, fp)
		case !active:
			continue
		case run.Version != seenBy[fp][run.Kind].version: // the runs that did see it decide
			_, err = tx.ExecContext(ctx, `DELETE FROM finding_runs WHERE fingerprint = ? AND run = ?`, fp, run.Kind)
			if err != nil {
				return nil, err
			}
			continue
		default:
			_, err = tx.ExecContext(ctx, `UPDATE findings SET status = ? WHERE fingerprint = ?`, string(core.StatusFixed), fp)
		}
		if err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM finding_runs WHERE fingerprint = ?`, fp); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return core.RankFindings(result), nil
}

// SetExplanation stores what an AI said about f, and the plan that it chose, unless another run has seen the finding since.
func (s *Store) SetExplanation(ctx context.Context, f core.Finding) error {
	plan, err := json.Marshal(f.Remediation)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `UPDATE findings SET ai_explanation = ?, remediation_json = ? WHERE fingerprint = ? AND last_seen_at = ?`,
		f.AIExplanation, string(plan), f.Fingerprint, formatTime(f.LastSeenAt))
	return err
}

// MarkFindingNotified transitions an active finding ('new' or 'regressed') to 'notified'.
func (s *Store) MarkFindingNotified(ctx context.Context, idOrShortID string) error {
	f, err := s.GetFinding(ctx, idOrShortID)
	if err != nil {
		return err
	}

	// Use one conditional UPDATE so a concurrent scan cannot mark the finding fixed
	// (or an operator suppress it) between the state check and the write.
	res, err := s.db.ExecContext(ctx, `UPDATE findings SET status = ? WHERE fingerprint = ? AND status IN (?, ?)`,
		string(core.StatusNotified), f.Fingerprint, string(core.StatusNew), string(core.StatusRegressed))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}

	cur, err := s.GetFinding(ctx, f.Fingerprint)
	if err != nil {
		return err
	}
	if cur.Status == core.StatusNotified || cur.Status == core.StatusTicketed {
		// Idempotent retry: preserve ticketed if already escalated to an issue tracker.
		return nil
	}
	return fmt.Errorf("%w: cannot mark %s finding as notified", ErrInvalidLifecycleTransition, cur.Status)
}

// MarkFindingTicketed transitions an active finding to 'ticketed' and records its external issue URL.
func (s *Store) MarkFindingTicketed(ctx context.Context, idOrShortID, ticketURL string) error {
	f, err := s.GetFinding(ctx, idOrShortID)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE findings SET status = ?, ticket_url = ? WHERE fingerprint = ? AND status IN (?, ?, ?, ?)`,
		string(core.StatusTicketed), strings.TrimSpace(ticketURL), f.Fingerprint,
		string(core.StatusNew), string(core.StatusNotified), string(core.StatusTicketed), string(core.StatusRegressed))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}

	cur, err := s.GetFinding(ctx, f.Fingerprint)
	if err != nil {
		return err
	}
	return fmt.Errorf("%w: cannot mark %s finding as ticketed", ErrInvalidLifecycleTransition, cur.Status)
}

// AcceptFinding marks a finding as 'accepted' with a MANDATORY non-zero expiration timestamp.
func (s *Store) AcceptFinding(ctx context.Context, idOrShortID string, expiresAt time.Time) error {
	if expiresAt.IsZero() {
		return ErrExpiryRequired
	}
	exp := expiresAt.UTC()
	return s.TransitionFindingStatus(ctx, idOrShortID, core.StatusAccepted, &exp)
}

// AllowlistFinding marks a finding as 'allowlisted' (false positive), optionally with an expiration timestamp.
func (s *Store) AllowlistFinding(ctx context.Context, idOrShortID string, expiresAt *time.Time) error {
	return s.TransitionFindingStatus(ctx, idOrShortID, core.StatusAllowlisted, expiresAt)
}

// TransitionFindingStatus updates a finding's lifecycle state, enforcing that 'accepted' always carries expires_at.
func (s *Store) TransitionFindingStatus(ctx context.Context, idOrShortID string, status core.FindingStatus, expiresAt *time.Time) error {
	if !status.Valid() {
		return fmt.Errorf("store: invalid finding status %q", status)
	}
	if status == core.StatusAccepted && (expiresAt == nil || expiresAt.IsZero()) {
		return ErrExpiryRequired
	}
	f, err := s.GetFinding(ctx, idOrShortID)
	if err != nil {
		return err
	}

	var expVal any
	if expiresAt != nil && !expiresAt.IsZero() {
		expVal = formatTime(expiresAt.UTC())
	} else {
		expVal = nil
	}

	res, err := s.db.ExecContext(ctx, `UPDATE findings SET status = ?, expires_at = ? WHERE fingerprint = ?`,
		string(status), expVal, f.Fingerprint)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// GetFinding retrieves a finding by exact 64-char fingerprint, exact ID, or unique ShortID prefix (e.g. "7f3e2a91").
func (s *Store) GetFinding(ctx context.Context, idOrShortID string) (*core.Finding, error) {
	key := strings.TrimSpace(idOrShortID)
	if key == "" {
		return nil, ErrNotFound
	}

	row := s.db.QueryRowContext(ctx, selectFindingsBaseSQL+` WHERE fingerprint = ? OR id = ? LIMIT 1`, key, key)
	f, err := decodeFinding(row)
	if err == nil {
		return f, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return nil, err
	}

	rows, err := s.db.QueryContext(ctx, selectFindingsBaseSQL+` WHERE fingerprint LIKE ? LIMIT 2`, key+"%")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var matches []*core.Finding
	for rows.Next() {
		item, err := decodeFinding(rows)
		if err != nil {
			return nil, err
		}
		matches = append(matches, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	switch len(matches) {
	case 0:
		return nil, ErrNotFound
	case 1:
		return matches[0], nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrAmbiguousShortID, key)
	}
}

// ListFindings returns findings matching filter, deterministically sorted via core.RankFindings. It leaves out
// those of uncovered targets (see SetUncovered).
func (s *Store) ListFindings(ctx context.Context, filter FindingFilter) ([]core.Finding, error) {
	query := selectFindingsBaseSQL + ` WHERE asset_host NOT IN (SELECT target_id FROM uncovered_targets)`
	var args []any

	if filter.ActiveOnly {
		query += ` AND status IN (?, ?, ?, ?)`
		args = append(args,
			string(core.StatusNew),
			string(core.StatusNotified),
			string(core.StatusTicketed),
			string(core.StatusRegressed),
		)
	} else if len(filter.Statuses) > 0 {
		placeholders := make([]string, len(filter.Statuses))
		for i, st := range filter.Statuses {
			placeholders[i] = "?"
			args = append(args, string(st))
		}
		query += ` AND status IN (` + strings.Join(placeholders, ",") + `)`
	}
	if filter.TargetHost != "" {
		query += ` AND asset_host = ?`
		args = append(args, filter.TargetHost)
	}
	if filter.Scope != "" {
		query += ` AND asset_scope = ?`
		args = append(args, string(filter.Scope))
	}
	if filter.Module != "" {
		query += ` AND module = ?`
		args = append(args, filter.Module)
	}
	if filter.SeenByRun != "" {
		query += ` AND (NOT EXISTS (SELECT 1 FROM finding_runs r WHERE r.fingerprint = findings.fingerprint)
	OR EXISTS (SELECT 1 FROM finding_runs r WHERE r.fingerprint = findings.fingerprint AND r.run = ? AND r.seen_at != ''))`
		args = append(args, filter.SeenByRun)
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []core.Finding
	for rows.Next() {
		f, err := decodeFinding(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *f)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return core.RankFindings(list), nil
}

const selectFindingsBaseSQL = `
SELECT
	fingerprint, id, rule_id, module, title, severity, impact,
	asset_json, reach_json, vuln_json, evidence_json, attack_path_json,
	history_days, remediation_json, explanation, ai_explanation,
	status, ticket_url, expires_at, first_seen_at, last_seen_at
FROM findings`

func loadAllFindingsMapTx(ctx context.Context, tx *sql.Tx) (map[string]core.Finding, error) {
	rows, err := tx.QueryContext(ctx, selectFindingsBaseSQL)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]core.Finding)
	for rows.Next() {
		f, err := decodeFinding(rows)
		if err != nil {
			return nil, err
		}
		out[f.Fingerprint] = *f
	}
	return out, rows.Err()
}

func upsertFindingRowTx(ctx context.Context, tx *sql.Tx, f core.Finding) error {
	f.Evidence = core.SanitizeEvidence(f.Evidence)

	assetBytes, err := json.Marshal(f.Asset)
	if err != nil {
		return err
	}
	reachBytes, err := json.Marshal(f.Reachability)
	if err != nil {
		return err
	}
	var vulnStr string
	if f.Vuln != nil {
		vb, err := json.Marshal(f.Vuln)
		if err != nil {
			return err
		}
		vulnStr = string(vb)
	}
	evBytes, err := json.Marshal(f.Evidence)
	if err != nil {
		return err
	}
	if len(evBytes) == 0 || string(evBytes) == "null" {
		evBytes = []byte("{}")
	}
	apBytes, err := json.Marshal(f.AttackPath)
	if err != nil {
		return err
	}
	if len(apBytes) == 0 || string(apBytes) == "null" {
		apBytes = []byte("[]")
	}
	remBytes, err := json.Marshal(f.Remediation)
	if err != nil {
		return err
	}

	var historyDaysVal any
	if f.HistoryDays != nil {
		historyDaysVal = *f.HistoryDays
	}
	var expiresVal any
	if f.ExpiresAt != nil && !f.ExpiresAt.IsZero() {
		expiresVal = formatTime(f.ExpiresAt.UTC())
	}

	_, err = tx.ExecContext(ctx, `
INSERT INTO findings (
	fingerprint, id, rule_id, module, title, severity, impact,
	asset_json, asset_host, asset_scope, reach_json, vuln_json,
	evidence_json, attack_path_json, history_days, remediation_json,
	explanation, ai_explanation, status, ticket_url, expires_at,
	first_seen_at, last_seen_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(fingerprint) DO UPDATE SET
	id               = excluded.id,
	rule_id          = excluded.rule_id,
	module           = excluded.module,
	title            = excluded.title,
	severity         = excluded.severity,
	impact           = excluded.impact,
	asset_json       = excluded.asset_json,
	asset_host       = excluded.asset_host,
	asset_scope      = excluded.asset_scope,
	reach_json       = excluded.reach_json,
	vuln_json        = excluded.vuln_json,
	evidence_json    = excluded.evidence_json,
	attack_path_json = excluded.attack_path_json,
	history_days     = excluded.history_days,
	remediation_json = excluded.remediation_json,
	explanation      = excluded.explanation,
	ai_explanation   = excluded.ai_explanation,
	status           = excluded.status,
	ticket_url       = excluded.ticket_url,
	expires_at       = excluded.expires_at,
	first_seen_at    = excluded.first_seen_at,
	last_seen_at     = excluded.last_seen_at
`,
		f.Fingerprint, f.ID, f.RuleID, f.Module, f.Title, string(f.Severity), string(f.Impact),
		string(assetBytes), f.Asset.Host, string(f.Asset.Scope), string(reachBytes), vulnStr,
		string(evBytes), string(apBytes), historyDaysVal, string(remBytes),
		f.Explanation, f.AIExplanation, string(f.Status), f.TicketURL, expiresVal,
		formatTime(f.FirstSeenAt), formatTime(f.LastSeenAt),
	)
	return err
}

func decodeFinding(sc rowScanner) (*core.Finding, error) {
	var (
		f                                              core.Finding
		sev, imp, statusStr                            string
		assetJSON, reachJSON, vulnJSON, evJSON, apJSON string
		remJSON                                        string
		historyDays                                    sql.NullInt64
		expiresRaw                                     sql.NullString
		firstSeenRaw, lastSeenRaw                      string
	)
	err := sc.Scan(
		&f.Fingerprint, &f.ID, &f.RuleID, &f.Module, &f.Title, &sev, &imp,
		&assetJSON, &reachJSON, &vulnJSON, &evJSON, &apJSON,
		&historyDays, &remJSON, &f.Explanation, &f.AIExplanation,
		&statusStr, &f.TicketURL, &expiresRaw, &firstSeenRaw, &lastSeenRaw,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	f.Severity = core.RiskLevel(sev)
	f.Impact = core.ImpactLevel(imp)
	f.Status = core.FindingStatus(statusStr)

	if assetJSON != "" {
		if err := json.Unmarshal([]byte(assetJSON), &f.Asset); err != nil {
			return nil, err
		}
	}
	if reachJSON != "" {
		if err := json.Unmarshal([]byte(reachJSON), &f.Reachability); err != nil {
			return nil, err
		}
	}
	if vulnJSON != "" {
		var vi core.VulnIntel
		if err := json.Unmarshal([]byte(vulnJSON), &vi); err != nil {
			return nil, err
		}
		f.Vuln = &vi
	}
	if evJSON != "" && evJSON != "{}" {
		if err := json.Unmarshal([]byte(evJSON), &f.Evidence); err != nil {
			return nil, err
		}
	}
	if apJSON != "" && apJSON != "[]" {
		if err := json.Unmarshal([]byte(apJSON), &f.AttackPath); err != nil {
			return nil, err
		}
	}
	if remJSON != "" && remJSON != "{}" {
		if err := json.Unmarshal([]byte(remJSON), &f.Remediation); err != nil {
			return nil, err
		}
	}
	if historyDays.Valid {
		hd := int(historyDays.Int64)
		f.HistoryDays = &hd
	}
	if expiresRaw.Valid && expiresRaw.String != "" {
		et, err := parseTime(expiresRaw.String)
		if err != nil {
			return nil, err
		}
		f.ExpiresAt = &et
	}
	if f.FirstSeenAt, err = parseTime(firstSeenRaw); err != nil {
		return nil, err
	}
	if f.LastSeenAt, err = parseTime(lastSeenRaw); err != nil {
		return nil, err
	}
	return &f, nil
}
