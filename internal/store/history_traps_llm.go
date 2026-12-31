package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

// LoginHistorySummary summarizes accumulated user login observations across KYUU runs.
type LoginHistorySummary struct {
	TargetID        string     `json:"target_id"`
	Username        string     `json:"username"`
	FirstObservedAt time.Time  `json:"first_observed_at"`
	LastObservedAt  time.Time  `json:"last_observed_at"`
	LastLoginAt     *time.Time `json:"last_login_at,omitempty"`
	Source          string     `json:"source,omitempty"`
	HistoryDays     int        `json:"history_days"`
	InactiveDays    *int       `json:"inactive_days,omitempty"`
}

// HistoryLabel returns the concise data-gap notation (e.g. "history 12 d").
func (l LoginHistorySummary) HistoryLabel() string {
	return fmt.Sprintf("history %d d", l.HistoryDays)
}

// RecordLoginObservation accumulates login observations for (targetID, username) across scan runs.
// windowStart denotes the earliest log coverage observed during this run (defaults to observedAt if zero),
// while lastLoginAt records the user's most recent known login (nullable if never seen logging in).
func (s *Store) RecordLoginObservation(
	ctx context.Context,
	targetID, username string,
	lastLoginAt *time.Time,
	windowStart, observedAt time.Time,
	source string,
) (LoginHistorySummary, error) {
	targetID = strings.TrimSpace(targetID)
	username = strings.TrimSpace(username)
	if targetID == "" || username == "" {
		return LoginHistorySummary{}, errors.New("store: target_id and username are required")
	}
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	} else {
		observedAt = observedAt.UTC()
	}
	if windowStart.IsZero() || windowStart.After(observedAt) {
		windowStart = observedAt
	} else {
		windowStart = windowStart.UTC()
	}
	if lastLoginAt != nil && !lastLoginAt.IsZero() {
		lt := lastLoginAt.UTC()
		lastLoginAt = &lt
		if lt.Before(windowStart) {
			windowStart = lt
		}
	} else {
		lastLoginAt = nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return LoginHistorySummary{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var (
		firstObsRaw, lastObsRaw string
		existingLoginRaw        sql.NullString
		existingSource          string
	)
	err = tx.QueryRowContext(ctx, `
SELECT first_observed_at, last_observed_at, last_login_at, source
FROM login_history WHERE target_id = ? AND username = ?`, targetID, username).
		Scan(&firstObsRaw, &lastObsRaw, &existingLoginRaw, &existingSource)

	firstObs := windowStart
	lastObs := observedAt
	mergedLogin := lastLoginAt
	mergedSource := source

	if err == nil {
		if prevFirst, pErr := parseTime(firstObsRaw); pErr == nil && !prevFirst.IsZero() && prevFirst.Before(firstObs) {
			firstObs = prevFirst
		}
		if prevLast, pErr := parseTime(lastObsRaw); pErr == nil && prevLast.After(lastObs) {
			lastObs = prevLast
		}
		if existingLoginRaw.Valid && existingLoginRaw.String != "" {
			if prevLogin, pErr := parseTime(existingLoginRaw.String); pErr == nil && !prevLogin.IsZero() {
				if mergedLogin == nil || prevLogin.After(*mergedLogin) {
					cp := prevLogin
					mergedLogin = &cp
				}
			}
		}
		if mergedSource == "" {
			mergedSource = existingSource
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return LoginHistorySummary{}, err
	}

	var loginVal any
	if mergedLogin != nil {
		loginVal = formatTime(*mergedLogin)
	}

	_, err = tx.ExecContext(ctx, `
INSERT INTO login_history (target_id, username, first_observed_at, last_observed_at, last_login_at, source)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(target_id, username) DO UPDATE SET
	first_observed_at = excluded.first_observed_at,
	last_observed_at  = excluded.last_observed_at,
	last_login_at     = excluded.last_login_at,
	source            = excluded.source
`, targetID, username, formatTime(firstObs), formatTime(lastObs), loginVal, mergedSource)
	if err != nil {
		return LoginHistorySummary{}, err
	}
	if err := tx.Commit(); err != nil {
		return LoginHistorySummary{}, err
	}

	return buildLoginSummary(targetID, username, firstObs, lastObs, mergedLogin, mergedSource, observedAt), nil
}

// RecordUserLogin is a convenience wrapper around RecordLoginObservation when windowStart equals observedAt.
func (s *Store) RecordUserLogin(ctx context.Context, targetID, username string, lastLoginAt *time.Time, observedAt time.Time) (LoginHistorySummary, error) {
	return s.RecordLoginObservation(ctx, targetID, username, lastLoginAt, observedAt, observedAt, "")
}

// GetLoginHistory retrieves the accumulated login history and "history N d" span for (targetID, username) as of asOf.
func (s *Store) GetLoginHistory(ctx context.Context, targetID, username string, asOf time.Time) (LoginHistorySummary, error) {
	var (
		firstObsRaw, lastObsRaw string
		loginRaw                sql.NullString
		source                  string
	)
	err := s.db.QueryRowContext(ctx, `
SELECT first_observed_at, last_observed_at, last_login_at, source
FROM login_history WHERE target_id = ? AND username = ?`, targetID, username).
		Scan(&firstObsRaw, &lastObsRaw, &loginRaw, &source)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return LoginHistorySummary{}, ErrNotFound
		}
		return LoginHistorySummary{}, err
	}
	firstObs, err := parseTime(firstObsRaw)
	if err != nil {
		return LoginHistorySummary{}, err
	}
	lastObs, err := parseTime(lastObsRaw)
	if err != nil {
		return LoginHistorySummary{}, err
	}
	var loginPtr *time.Time
	if loginRaw.Valid && loginRaw.String != "" {
		lt, err := parseTime(loginRaw.String)
		if err != nil {
			return LoginHistorySummary{}, err
		}
		loginPtr = &lt
	}
	if asOf.IsZero() {
		asOf = lastObs
	}
	return buildLoginSummary(targetID, username, firstObs, lastObs, loginPtr, source, asOf), nil
}

// ListTargetLoginHistory returns accumulated login summaries for all observed users on targetID.
func (s *Store) ListTargetLoginHistory(ctx context.Context, targetID string, asOf time.Time) ([]LoginHistorySummary, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT username, first_observed_at, last_observed_at, last_login_at, source
FROM login_history WHERE target_id = ? ORDER BY username ASC`, targetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []LoginHistorySummary
	for rows.Next() {
		var (
			username, firstRaw, lastRaw, source string
			loginRaw                            sql.NullString
		)
		if err := rows.Scan(&username, &firstRaw, &lastRaw, &loginRaw, &source); err != nil {
			return nil, err
		}
		firstObs, err := parseTime(firstRaw)
		if err != nil {
			return nil, err
		}
		lastObs, err := parseTime(lastRaw)
		if err != nil {
			return nil, err
		}
		var loginPtr *time.Time
		if loginRaw.Valid && loginRaw.String != "" {
			lt, err := parseTime(loginRaw.String)
			if err != nil {
				return nil, err
			}
			loginPtr = &lt
		}
		ref := asOf
		if ref.IsZero() {
			ref = lastObs
		}
		out = append(out, buildLoginSummary(targetID, username, firstObs, lastObs, loginPtr, source, ref))
	}
	return out, rows.Err()
}

func buildLoginSummary(targetID, username string, firstObs, lastObs time.Time, lastLogin *time.Time, source string, asOf time.Time) LoginHistorySummary {
	ref := asOf.UTC()
	if ref.Before(lastObs) {
		ref = lastObs
	}
	historyDays := int(ref.Sub(firstObs).Hours() / 24)
	if historyDays < 0 {
		historyDays = 0
	}
	var inactivePtr *int
	if lastLogin != nil {
		inact := int(ref.Sub(*lastLogin).Hours() / 24)
		if inact < 0 {
			inact = 0
		}
		inactivePtr = &inact
	}
	return LoginHistorySummary{
		TargetID:        targetID,
		Username:        username,
		FirstObservedAt: firstObs,
		LastObservedAt:  lastObs,
		LastLoginAt:     lastLogin,
		Source:          source,
		HistoryDays:     historyDays,
		InactiveDays:    inactivePtr,
	}
}

// SaveTrap persists an IssuedTrap record (defanging any CallbackURL automatically if DefangedURL is unset).
func (s *Store) SaveTrap(ctx context.Context, trap core.IssuedTrap) error {
	if strings.TrimSpace(trap.ID) == "" || strings.TrimSpace(trap.TokenID) == "" {
		return errors.New("store: trap id and token_id are required")
	}
	if trap.DefangedURL == "" && trap.CallbackURL != "" {
		trap.DefangedURL = core.DefangURL(trap.CallbackURL)
	}
	if trap.CreatedAt.IsZero() {
		trap.CreatedAt = time.Now().UTC()
	}
	metaBytes, err := json.Marshal(trap.Metadata)
	if err != nil {
		return err
	}
	if len(metaBytes) == 0 || string(metaBytes) == "null" {
		metaBytes = []byte("{}")
	}
	activeInt := 0
	if trap.Active {
		activeInt = 1
	}

	_, err = s.db.ExecContext(ctx, `
INSERT INTO traps (
	id, token_id, plugin_id, tier, target_id, host, location,
	callback_url, defanged_url, credential_hint, active, metadata_json, created_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	token_id        = excluded.token_id,
	plugin_id       = excluded.plugin_id,
	tier            = excluded.tier,
	target_id       = excluded.target_id,
	host            = excluded.host,
	location        = excluded.location,
	callback_url    = excluded.callback_url,
	defanged_url    = excluded.defanged_url,
	credential_hint = excluded.credential_hint,
	active          = excluded.active,
	metadata_json   = excluded.metadata_json
`,
		trap.ID, trap.TokenID, trap.PluginID, string(trap.Tier), trap.TargetID,
		trap.Host, trap.Location, trap.CallbackURL, trap.DefangedURL,
		trap.CredentialHint, activeInt, string(metaBytes), formatTime(trap.CreatedAt),
	)
	return err
}

// GetTrap retrieves an IssuedTrap by ID.
func (s *Store) GetTrap(ctx context.Context, id string) (*core.IssuedTrap, error) {
	row := s.db.QueryRowContext(ctx, selectTrapsBaseSQL+` WHERE id = ?`, id)
	return decodeTrap(row)
}

// GetTrapByToken retrieves an IssuedTrap by its unique canary token ID.
func (s *Store) GetTrapByToken(ctx context.Context, tokenID string) (*core.IssuedTrap, error) {
	row := s.db.QueryRowContext(ctx, selectTrapsBaseSQL+` WHERE token_id = ?`, tokenID)
	return decodeTrap(row)
}

// ListTraps returns issued traps optionally filtered by tier and active-only flag.
func (s *Store) ListTraps(ctx context.Context, tier core.TrapTier, activeOnly bool) ([]core.IssuedTrap, error) {
	query := selectTrapsBaseSQL + ` WHERE 1=1`
	var args []any
	if tier != "" {
		query += ` AND tier = ?`
		args = append(args, string(tier))
	}
	if activeOnly {
		query += ` AND active = 1`
	}
	query += ` ORDER BY created_at DESC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.IssuedTrap
	for rows.Next() {
		t, err := decodeTrap(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

const selectTrapsBaseSQL = `
SELECT id, token_id, plugin_id, tier, target_id, host, location,
       callback_url, defanged_url, credential_hint, active, metadata_json, created_at
FROM traps`

func decodeTrap(sc rowScanner) (*core.IssuedTrap, error) {
	var (
		t                        core.IssuedTrap
		tierStr, metaJSON, ctRaw string
		activeInt                int
	)
	err := sc.Scan(
		&t.ID, &t.TokenID, &t.PluginID, &tierStr, &t.TargetID, &t.Host, &t.Location,
		&t.CallbackURL, &t.DefangedURL, &t.CredentialHint, &activeInt, &metaJSON, &ctRaw,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	t.Tier = core.TrapTier(tierStr)
	t.Active = activeInt != 0
	if metaJSON != "" && metaJSON != "{}" {
		if err := json.Unmarshal([]byte(metaJSON), &t.Metadata); err != nil {
			return nil, err
		}
	}
	if t.CreatedAt, err = parseTime(ctRaw); err != nil {
		return nil, err
	}
	return &t, nil
}

// TrapEventFilter filters canary trigger events queried from SQLite.
type TrapEventFilter struct {
	TrapID          string
	Tier            core.TrapTier
	Kind            core.TrapEventKind
	ExcludeSelfTest bool
	Since           time.Time
	Until           time.Time
	Brief           bool // what was sent is left out, except for private decoys
}

// RecordTrapEvent sanitizes untrusted attacker strings (User-Agent, request summary, route path)
// and persists the canary trigger event.
func (s *Store) RecordTrapEvent(ctx context.Context, ev core.TrapTriggerEvent) error {
	if strings.TrimSpace(ev.ID) == "" {
		ev.ID = core.ComputeFingerprint(ev.TokenID, ev.SourceIP, ev.TriggeredAt.UTC().Format(time.RFC3339Nano))[:16]
	}
	if ev.TriggeredAt.IsZero() {
		ev.TriggeredAt = time.Now().UTC()
	}
	ev.UserAgent = core.SanitizeUntrustedText(ev.UserAgent, 256)
	ev.RequestSummary = core.SanitizeUntrustedText(ev.RequestSummary, 512)
	ev.RoutePath = core.SanitizeUntrustedText(ev.RoutePath, 256)
	ev.CredentialUsed = core.SanitizeUntrustedText(ev.CredentialUsed, 128)

	if ev.Kind == "" {
		switch {
		case ev.SelfTest:
			ev.Kind = core.TrapEventSelfTest
		case ev.PublicScanner:
			ev.Kind = core.TrapEventPublicLeak
		case ev.Tier == core.TrapTierInternal:
			ev.Kind = core.TrapEventIntrusion
		default:
			ev.Kind = core.TrapEventRecon
		}
	}

	safeHeaders := make(map[string]string, len(ev.Headers))
	for k, v := range ev.Headers {
		safeHeaders[core.SanitizeUntrustedText(k, 64)] = core.SanitizeUntrustedText(v, 256)
	}
	hdrBytes, err := json.Marshal(safeHeaders)
	if err != nil {
		return err
	}

	selfTestInt := 0
	if ev.SelfTest {
		selfTestInt = 1
	}
	pubScanInt := 0
	if ev.PublicScanner {
		pubScanInt = 1
	}

	_, err = s.db.ExecContext(ctx, `
INSERT INTO trap_events (
	id, trap_id, token_id, tier, kind, host, source_ip, asn, country,
	user_agent, credential_used, route_path, request_summary,
	self_test, public_scanner, headers_json, triggered_at, source_verified
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.ID, ev.TrapID, ev.TokenID, string(ev.Tier), string(ev.Kind), ev.Host,
		ev.SourceIP, ev.ASN, ev.Country, ev.UserAgent, ev.CredentialUsed,
		ev.RoutePath, ev.RequestSummary, selfTestInt, pubScanInt,
		string(hdrBytes), formatTime(ev.TriggeredAt), ev.SourceVerified,
	)
	return err
}

// ListTrapEvents queries stored canary trigger events ordered newest-first. It leaves SourceVerified unset, so that a
// block for a stored event always waits for a person. See VerifiedTrapEvents.
func (s *Store) ListTrapEvents(ctx context.Context, filter TrapEventFilter) ([]core.TrapTriggerEvent, error) {
	agent, summary, headers := "user_agent", "request_summary", "headers_json"
	if filter.Brief {
		agent = "CASE tier WHEN 'internal' THEN user_agent ELSE '' END"
		summary = "CASE tier WHEN 'internal' THEN request_summary ELSE '' END"
		headers = "CASE tier WHEN 'internal' THEN headers_json ELSE '' END"
	}
	query := `
SELECT id, trap_id, token_id, tier, kind, host, source_ip, asn, country,
       ` + agent + `, credential_used, route_path, ` + summary + `,
       self_test, public_scanner, ` + headers + `, triggered_at
FROM trap_events WHERE 1=1`
	var args []any

	if filter.TrapID != "" {
		query += ` AND trap_id = ?`
		args = append(args, filter.TrapID)
	}
	if filter.Tier != "" {
		query += ` AND tier = ?`
		args = append(args, string(filter.Tier))
	}
	if filter.Kind != "" {
		query += ` AND kind = ?`
		args = append(args, string(filter.Kind))
	}
	if filter.ExcludeSelfTest {
		query += ` AND self_test = 0`
	}
	if !filter.Since.IsZero() {
		query += ` AND triggered_at >= ?`
		args = append(args, formatTime(filter.Since))
	}
	if !filter.Until.IsZero() {
		query += ` AND triggered_at <= ?`
		args = append(args, formatTime(filter.Until))
	}
	query += ` ORDER BY triggered_at DESC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.TrapTriggerEvent
	for rows.Next() {
		var (
			ev                               core.TrapTriggerEvent
			tierStr, kindStr, hdrJSON, tsRaw string
			selfInt, pubInt                  int
		)
		if err := rows.Scan(
			&ev.ID, &ev.TrapID, &ev.TokenID, &tierStr, &kindStr, &ev.Host,
			&ev.SourceIP, &ev.ASN, &ev.Country, &ev.UserAgent, &ev.CredentialUsed,
			&ev.RoutePath, &ev.RequestSummary, &selfInt, &pubInt, &hdrJSON, &tsRaw,
		); err != nil {
			return nil, err
		}
		ev.Tier = core.TrapTier(tierStr)
		ev.Kind = core.TrapEventKind(kindStr)
		ev.SelfTest = selfInt != 0
		ev.PublicScanner = pubInt != 0
		if hdrJSON != "" && hdrJSON != "{}" {
			if err := json.Unmarshal([]byte(hdrJSON), &ev.Headers); err != nil {
				return nil, err
			}
		}
		if ev.TriggeredAt, err = parseTime(tsRaw); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// VisitTrapEventSources streams who used a decoy, without the tests: internal decoys with a verified source first, then
// newest-first.
func (s *Store) VisitTrapEventSources(ctx context.Context, since, until time.Time, visit func(core.TrapTriggerEvent)) error {
	rows, err := s.db.QueryContext(ctx, `SELECT id, source_ip, triggered_at, tier, kind, public_scanner, source_verified FROM trap_events
WHERE self_test = 0 AND triggered_at >= ? AND triggered_at <= ?
ORDER BY tier = ? AND source_verified = 1 DESC, triggered_at DESC, id DESC`,
		formatTime(since), formatTime(until), string(core.TrapTierInternal))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var ev core.TrapTriggerEvent
		var ts string
		if err := rows.Scan(&ev.ID, &ev.SourceIP, &ts, &ev.Tier, &ev.Kind, &ev.PublicScanner, &ev.SourceVerified); err != nil {
			return err
		}
		if ev.TriggeredAt, err = parseTime(ts); err != nil {
			return err
		}
		visit(ev)
	}
	return rows.Err()
}

func redactionMapAAD(sessionID string) []byte {
	return []byte("kyuu-redaction-map:" + sessionID)
}

// SaveRedactionMap encrypts an LLM semantic placeholder mapping (e.g. IP_PUB_01 -> real IP)
// using the unlocked Vault's AES-256-GCM key before persisting to SQLite.
func (s *Store) SaveRedactionMap(ctx context.Context, sessionID string, mapping map[string]string, vault *security.Vault, ttl time.Duration) error {
	if vault == nil {
		return errors.New("store: vault is required to encrypt redaction map")
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return errors.New("store: session_id is required")
	}
	pt, err := json.Marshal(mapping)
	if err != nil {
		return err
	}
	ciphertext, err := vault.EncryptBlob(pt, redactionMapAAD(sessionID))
	if err != nil {
		return err
	}
	return s.saveEncryptedRedactionBlob(ctx, sessionID, ciphertext, ttl)
}

// SaveRedactionMapWithKey encrypts and persists a placeholder mapping using an explicit 32-byte AES-256 key.
func (s *Store) SaveRedactionMapWithKey(ctx context.Context, sessionID string, mapping map[string]string, key []byte, ttl time.Duration) error {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return errors.New("store: session_id is required")
	}
	pt, err := json.Marshal(mapping)
	if err != nil {
		return err
	}
	ciphertext, err := security.EncryptAES256GCM(key, pt, redactionMapAAD(sessionID))
	if err != nil {
		return err
	}
	return s.saveEncryptedRedactionBlob(ctx, sessionID, ciphertext, ttl)
}

func (s *Store) saveEncryptedRedactionBlob(ctx context.Context, sessionID string, ciphertext []byte, ttl time.Duration) error {
	now := time.Now().UTC()
	var expVal any
	if ttl > 0 {
		expVal = formatTime(now.Add(ttl))
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO redaction_maps (session_id, ciphertext, created_at, expires_at)
VALUES (?, ?, ?, ?)
ON CONFLICT(session_id) DO UPDATE SET
	ciphertext = excluded.ciphertext,
	created_at = excluded.created_at,
	expires_at = excluded.expires_at`,
		sessionID, ciphertext, formatTime(now), expVal,
	)
	return err
}

// GetRedactionMap loads and decrypts an LLM placeholder mapping using the unlocked Vault.
func (s *Store) GetRedactionMap(ctx context.Context, sessionID string, vault *security.Vault) (map[string]string, error) {
	if vault == nil {
		return nil, errors.New("store: vault is required to decrypt redaction map")
	}
	blob, err := s.loadEncryptedRedactionBlob(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	pt, err := vault.DecryptBlob(blob, redactionMapAAD(strings.TrimSpace(sessionID)))
	if err != nil {
		return nil, err
	}
	out := make(map[string]string)
	if err := json.Unmarshal(pt, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetRedactionMapWithKey loads and decrypts an LLM placeholder mapping using a 32-byte AES-256 key.
func (s *Store) GetRedactionMapWithKey(ctx context.Context, sessionID string, key []byte) (map[string]string, error) {
	blob, err := s.loadEncryptedRedactionBlob(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	pt, err := security.DecryptAES256GCM(key, blob, redactionMapAAD(strings.TrimSpace(sessionID)))
	if err != nil {
		return nil, err
	}
	out := make(map[string]string)
	if err := json.Unmarshal(pt, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) loadEncryptedRedactionBlob(ctx context.Context, sessionID string) ([]byte, error) {
	sessionID = strings.TrimSpace(sessionID)
	var (
		blob   []byte
		expRaw sql.NullString
	)
	err := s.db.QueryRowContext(ctx, `SELECT ciphertext, expires_at FROM redaction_maps WHERE session_id = ?`, sessionID).
		Scan(&blob, &expRaw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if expRaw.Valid && expRaw.String != "" {
		exp, err := parseTime(expRaw.String)
		if err != nil {
			return nil, err
		}
		if !time.Now().UTC().Before(exp) {
			_, _ = s.db.ExecContext(ctx, `DELETE FROM redaction_maps WHERE session_id = ?`, sessionID)
			return nil, ErrNotFound
		}
	}
	return blob, nil
}

// TokenUsageSummary aggregates daily and monthly LLM token consumption for cost guardrails.
type TokenUsageSummary struct {
	Date                    string `json:"date"`
	Month                   string `json:"month"`
	DailyPromptTokens       int    `json:"daily_prompt_tokens"`
	DailyCompletionTokens   int    `json:"daily_completion_tokens"`
	DailyTotalTokens        int    `json:"daily_total_tokens"`
	DailyCalls              int    `json:"daily_calls"`
	MonthlyPromptTokens     int    `json:"monthly_prompt_tokens"`
	MonthlyCompletionTokens int    `json:"monthly_completion_tokens"`
	MonthlyTotalTokens      int    `json:"monthly_total_tokens"`
	MonthlyCalls            int    `json:"monthly_calls"`
}

// RecordTokenUsage atomically increments daily and monthly LLM token usage counters.
func (s *Store) RecordTokenUsage(ctx context.Context, at time.Time, provider, model string, promptTokens, completionTokens int) error {
	if at.IsZero() {
		at = time.Now().UTC()
	} else {
		at = at.UTC()
	}
	if provider == "" {
		provider = "unknown"
	}
	if model == "" {
		model = "unknown"
	}
	if promptTokens < 0 {
		promptTokens = 0
	}
	if completionTokens < 0 {
		completionTokens = 0
	}
	total := promptTokens + completionTokens
	day := at.Format("2006-01-02")

	_, err := s.db.ExecContext(ctx, `
INSERT INTO token_usage (usage_date, provider, model, prompt_tokens, completion_tokens, total_tokens, calls, updated_at)
VALUES (?, ?, ?, ?, ?, ?, 1, ?)
ON CONFLICT(usage_date, provider, model) DO UPDATE SET
	prompt_tokens     = token_usage.prompt_tokens + excluded.prompt_tokens,
	completion_tokens = token_usage.completion_tokens + excluded.completion_tokens,
	total_tokens      = token_usage.total_tokens + excluded.total_tokens,
	calls             = token_usage.calls + 1,
	updated_at        = excluded.updated_at`,
		day, provider, model, promptTokens, completionTokens, total, formatTime(at),
	)
	return err
}

// GetTokenUsageSummary returns aggregated UTC daily and monthly LLM token totals for the date/month containing at.
func (s *Store) GetTokenUsageSummary(ctx context.Context, at time.Time) (TokenUsageSummary, error) {
	if at.IsZero() {
		at = time.Now().UTC()
	} else {
		at = at.UTC()
	}
	day := at.Format("2006-01-02")
	month := at.Format("2006-01")

	summary := TokenUsageSummary{
		Date:  day,
		Month: month,
	}

	err := s.db.QueryRowContext(ctx, `
SELECT COALESCE(SUM(prompt_tokens), 0), COALESCE(SUM(completion_tokens), 0), COALESCE(SUM(total_tokens), 0), COALESCE(SUM(calls), 0)
FROM token_usage WHERE usage_date = ?`, day).
		Scan(&summary.DailyPromptTokens, &summary.DailyCompletionTokens, &summary.DailyTotalTokens, &summary.DailyCalls)
	if err != nil {
		return summary, err
	}

	err = s.db.QueryRowContext(ctx, `
SELECT COALESCE(SUM(prompt_tokens), 0), COALESCE(SUM(completion_tokens), 0), COALESCE(SUM(total_tokens), 0), COALESCE(SUM(calls), 0)
FROM token_usage WHERE usage_date LIKE ?`, month+"-%").
		Scan(&summary.MonthlyPromptTokens, &summary.MonthlyCompletionTokens, &summary.MonthlyTotalTokens, &summary.MonthlyCalls)
	if err != nil {
		return summary, err
	}
	return summary, nil
}

// CheckTokenBudget checks whether consuming estimatedTokens stays within dailyBudget and monthlyBudget (0 = unlimited).
func (s *Store) CheckTokenBudget(ctx context.Context, at time.Time, estimatedTokens, dailyBudget, monthlyBudget int) (bool, TokenUsageSummary, error) {
	if estimatedTokens < 0 {
		estimatedTokens = 0
	}
	summary, err := s.GetTokenUsageSummary(ctx, at)
	if err != nil {
		return false, summary, err
	}
	if dailyBudget > 0 && summary.DailyTotalTokens+estimatedTokens > dailyBudget {
		return false, summary, nil
	}
	if monthlyBudget > 0 && summary.MonthlyTotalTokens+estimatedTokens > monthlyBudget {
		return false, summary, nil
	}
	return true, summary, nil
}
