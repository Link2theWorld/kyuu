package app

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Link2theWorld/kyuu/internal/abuse"
	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/incident"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/traps"
)

const (
	abuseSince       = 7 * 24 * time.Hour // older attacks say little about who has an address now
	abuseEventMargin = time.Hour          // around a recorded event to include surrounding lines
	abusePause       = 2 * time.Second    // between two letters
	abuseFolder      = "abuse"
	abuseKeyName     = "abuse_dkim"
	abuseSelector    = "kyuu"
	maxLetterBytes   = 256 << 10
	maxUnreached     = 3
)

// ErrNotConfirmed says that a person has not agreed to send letters.
var ErrNotConfirmed = errors.New("app: nothing was sent: a person has to agree (--yes without a terminal)")

// AbuseOptions configures `kyuu abuse`.
type AbuseOptions struct {
	AccessLogs, SSHLogs []string      // those of auto_defense if both are empty
	Since               time.Duration // how old an attack may be; abuseSince if 0 (ignored when From is set)
	From                time.Time     // explicit start of period
	Until               time.Time     // explicit end of period; zero means now
	Addresses           []string      // if non-empty, look only at these addresses or networks
	Event               string        // recorded event ID to resolve on the server
	IDs                 []int64
	All                 bool
	NewKey              bool

	// Optional hooks and AI writer.
	Writer    AbuseWriter
	OnStep    func(string)
	Registry  *abuse.Registry
	Mailer    func(*abuse.Mailer)
	LookupSRV abuse.LookupSRV
	Pause     time.Duration // between two letters; abusePause if 0
}

// AbusePrepared is what came of a look for attackers to report.
type AbusePrepared struct {
	Folder        string               `json:"folder,omitempty"`
	Reports       []core.AbuseReport   `json:"reports"`
	LeftOut       []abuse.LeftOut      `json:"left_out"`
	PeriodFrom    time.Time            `json:"period_from,omitzero"`
	PeriodTo      time.Time            `json:"period_to,omitzero"`
	LogFrom       time.Time            `json:"log_from,omitzero"` // oldest log line when the period started before it
	FailedSources []core.SourceFailure `json:"failed_sources,omitempty"`
}

// abuseDesk prepares and sends reports for one config.
type abuseDesk struct {
	g     GlobalOptions
	cfg   *core.Config
	store *store.Store
}

func openAbuseDesk(g GlobalOptions) (*abuseDesk, error) {
	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		return nil, err
	}
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		return nil, err
	}
	return &abuseDesk{g, cfg, st}, nil
}

func (d *abuseDesk) Close() { _ = d.store.Close() }

// logs returns the logs to read for opts.
func (d *abuseDesk) logs(opts AbuseOptions) (access, ssh []string) {
	if len(opts.AccessLogs)+len(opts.SSHLogs) > 0 {
		return opts.AccessLogs, opts.SSHLogs
	}
	return d.cfg.AutoDefense.AccessLogPaths, d.cfg.AutoDefense.SSHLogPaths
}

// prepare looks for attackers in the logs and KYUU's own records, and writes a letter to each network that some came from.
// Nothing leaves.
func (d *abuseDesk) prepare(ctx context.Context, opts AbuseOptions) (*AbusePrepared, error) {
	step := func(name string) {
		if opts.OnStep != nil {
			opts.OnStep(name)
		}
	}
	step(dashboard.AbuseStepRead)
	now := d.g.nowUTC()
	since, until, addresses, err := d.resolveScope(ctx, opts, now)
	if err != nil {
		return nil, err
	}
	access, ssh := d.logs(opts)
	records, tokens, extraNames, err := d.records(ctx)
	if err != nil {
		return nil, err
	}
	if len(access)+len(ssh) == 0 && len(records) == 0 {
		return nil, errors.New("app: no logs to read: set auto_defense.access_log_paths or ssh_log_paths, or pass --from-access-log or --from-ssh-log")
	}
	decoys, err := decoyPaths(ctx, d.store)
	if err != nil {
		return nil, err
	}
	reports, err := d.store.ListAbuseReports(ctx)
	if err != nil {
		return nil, err
	}
	reported := make(map[string]time.Time)
	for _, r := range reports {
		if !r.Status.Reported() {
			continue
		}
		for _, s := range r.Sources {
			if r.SentAt.After(reported[s.Address]) {
				reported[s.Address] = r.SentAt
			}
		}
	}
	own, names, err := d.ours(ctx)
	if err != nil {
		return nil, err
	}
	names = append(names, extraNames...)
	out := &AbusePrepared{
		Reports:    []core.AbuseReport{},
		LeftOut:    []abuse.LeftOut{},
		PeriodFrom: since,
		PeriodTo:   until,
	}
	var logFrom time.Time
	attackers, left, err := abuse.Collect(ctx, abuse.Options{
		AccessLogs: access, SSHLogs: ssh, Decoys: decoys,
		Records: records, Tokens: tokens,
		Since: since, Until: until, Now: now, Zone: time.Local,
		Addresses: addresses, Own: own, Names: names, Reported: reported,
		OnLogStart: func(oldest time.Time) {
			if oldest.After(since) {
				logFrom = oldest
			}
		},
		OnStep: step,
	})
	var unread anomaly.LogErrors
	if err != nil && !errors.As(err, &unread) {
		return nil, err
	}
	out.LogFrom = logFrom
	for _, e := range unread {
		out.FailedSources = append(out.FailedSources, core.NewSourceFailure(core.SourceKindLog, e.Path, "", e.Err))
	}
	out.LeftOut = append(out.LeftOut, left...)

	step(dashboard.AbuseStepLookup)
	registry := opts.Registry
	if registry == nil {
		registry = &abuse.Registry{Client: d.g.HTTPClient}
	}
	drafts, left, err := abuse.Group(ctx, registry, attackers, d.cfg.Abuse.EffectiveMaxLetters())
	if err != nil {
		return nil, err
	}
	out.LeftOut = append(out.LeftOut, left...)

	step(dashboard.AbuseStepWrite)
	writer := opts.Writer
	if writer == nil {
		writer = d.defaultWriter()
	}
	if writer != nil {
		for i := range drafts {
			drafts[i].Summary = callAbuseWriter(ctx, writer, buildAbuseBrief(drafts[i]), tokens).Opening
		}
	}

	if len(drafts) > 0 {
		out.Folder = filepath.Join(filepath.Dir(d.cfg.Storage.DBPath), abuseFolder, now.Local().Format("2006-01-02-150405"))
		if err := os.MkdirAll(out.Folder, 0o700); err != nil {
			return nil, err
		}
	}
	for _, draft := range drafts {
		rep := draft.AbuseReport
		rep.CreatedAt = now
		if err := d.store.AddAbuseReport(ctx, &rep, func(rep *core.AbuseReport) error { return d.write(out.Folder, draft, rep) }); err != nil {
			return nil, err
		}
		out.Reports = append(out.Reports, rep)
	}
	if err := d.replace(ctx, reports, out.Reports); err != nil {
		return nil, err
	}
	if len(out.FailedSources) > 0 {
		return out, &PartialAuditError{Task: "abuse prepare", Failed: out.FailedSources}
	}
	return out, nil
}

// resolveScope turns opts into a time span and optional address set. Event IDs are always resolved from the store.
func (d *abuseDesk) resolveScope(ctx context.Context, opts AbuseOptions, now time.Time) (since, until time.Time, addrs []string, err error) {
	if ev := strings.TrimSpace(opts.Event); ev != "" {
		return d.resolveEvent(ctx, ev)
	}
	until = opts.Until
	if until.IsZero() {
		until = now
	}
	since = opts.From
	if since.IsZero() {
		since = now.Add(-cmp.Or(opts.Since, abuseSince))
	}
	if until.Before(since) {
		return time.Time{}, time.Time{}, nil, &dashboard.CodedError{
			Code: dashboard.CodeBadPeriod,
			Err:  errors.New("app: end of period is before its start"),
		}
	}
	return since, until, opts.Addresses, nil
}

// resolvePrepareRequest parses a browser prepare request without trusting any addresses from the client.
func (d *abuseDesk) resolvePrepareRequest(ctx context.Context, req dashboard.AbusePrepareRequest) (AbuseOptions, error) {
	var opts AbuseOptions
	if ev := strings.TrimSpace(req.Event); ev != "" {
		if _, _, _, err := d.resolveEvent(ctx, ev); err != nil {
			return opts, err
		}
		opts.Event = ev
		return opts, nil
	}
	if raw := strings.TrimSpace(req.From); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return opts, &dashboard.CodedError{Code: dashboard.CodeBadPeriod, Err: fmt.Errorf("app: invalid from time %q", core.SanitizeUntrustedText(raw, 40))}
		}
		opts.From = t.UTC()
	}
	if raw := strings.TrimSpace(req.To); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return opts, &dashboard.CodedError{Code: dashboard.CodeBadPeriod, Err: fmt.Errorf("app: invalid to time %q", core.SanitizeUntrustedText(raw, 40))}
		}
		opts.Until = t.UTC()
	}
	if !opts.From.IsZero() && !opts.Until.IsZero() && opts.Until.Before(opts.From) {
		return opts, &dashboard.CodedError{Code: dashboard.CodeBadPeriod, Err: errors.New("app: end of period is before its start")}
	}
	return opts, nil
}

// resolveEvent resolves a recorded intrusion, incident, decoy event, attack group, or enforcement action on the server.
func (d *abuseDesk) resolveEvent(ctx context.Context, raw string) (since, until time.Time, addrs []string, err error) {
	kind, id, hasPrefix := strings.Cut(strings.TrimSpace(raw), ":")
	if !hasPrefix {
		id = kind
		switch {
		case core.IsAttackID(id):
			kind = "attack"
		case core.IsEnforcementID(id):
			kind = "action"
		default:
			kind = "intrusion"
		}
	}
	var first, last time.Time
	seen := make(map[string]bool)
	add := func(ip string, at time.Time) {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			return
		}
		if _, perr := core.ParseAddrOrPrefix(ip); perr != nil {
			return
		}
		if !seen[ip] {
			seen[ip] = true
			addrs = append(addrs, ip)
		}
		if !at.IsZero() {
			if first.IsZero() || at.Before(first) {
				first = at
			}
			if at.After(last) {
				last = at
			}
		}
	}

	switch kind {
	case "intrusion", "incident":
		decoys, err := d.store.ListTraps(ctx, "", false)
		if err != nil {
			return time.Time{}, time.Time{}, nil, err
		}
		byID := make(map[string]core.IssuedTrap, len(decoys))
		byToken := make(map[string]core.IssuedTrap, len(decoys))
		for _, t := range decoys {
			byID[t.ID] = t
			byToken[t.TokenID] = t
		}
		events, err := d.store.ListTrapEvents(ctx, store.TrapEventFilter{ExcludeSelfTest: true})
		if err != nil {
			return time.Time{}, time.Time{}, nil, err
		}
		verified, _ := d.store.VerifiedTrapEvents(ctx)
		if kind == "intrusion" {
			for _, ev := range events {
				trap, ok := byID[ev.TrapID]
				if !ok {
					trap = byToken[ev.TokenID]
				}
				if _, _, intrID, ok := dashboard.DecoyUse(ev, trap); ok && intrID == id {
					add(ev.SourceIP, ev.TriggeredAt)
				}
			}
		} else {
			// Rebuild incident groups from stored events, matching dashboard/home.go.
			attacks := make(map[string]*incident.Attack)
			var order []string
			for _, ev := range events {
				trap, ok := byID[ev.TrapID]
				if !ok {
					trap = byToken[ev.TokenID]
				}
				host, ip, intrID, ok := dashboard.DecoyUse(ev, trap)
				if !ok {
					continue
				}
				a := attacks[intrID]
				if a == nil {
					a = &incident.Attack{ID: intrID, Host: host, IP: ip, Last: ev.TriggeredAt, First: ev.TriggeredAt}
					attacks[intrID] = a
					order = append(order, intrID)
				}
				if ev.TriggeredAt.Before(a.First) {
					a.First = ev.TriggeredAt
				}
				if ev.TriggeredAt.After(a.Last) {
					a.Last = ev.TriggeredAt
				}
				a.Verified = a.Verified || verified[ev.ID]
				if tok := firstNonEmpty(ev.TokenID, trap.TokenID); tok != "" && !slices.Contains(a.Decoys, tok) {
					a.Decoys = append(a.Decoys, tok)
				}
				if ev.UserAgent != "" && !slices.Contains(a.Tools, ev.UserAgent) {
					a.Tools = append(a.Tools, ev.UserAgent)
				}
				if rn := traps.ReadNetwork(ev); rn != "" && !slices.Contains(a.ReadBy, rn) {
					a.ReadBy = append(a.ReadBy, rn)
				}
			}
			list := make([]incident.Attack, 0, len(order))
			for _, intrID := range order {
				list = append(list, *attacks[intrID])
			}
			wanted := make(map[string]bool)
			for _, in := range incident.Group(list) {
				if in.ID == id || slices.Contains(in.Attacks, id) {
					for _, intrID := range in.Attacks {
						wanted[intrID] = true
					}
					break
				}
			}
			for _, ev := range events {
				trap, ok := byID[ev.TrapID]
				if !ok {
					trap = byToken[ev.TokenID]
				}
				if _, _, intrID, ok := dashboard.DecoyUse(ev, trap); ok && wanted[intrID] {
					add(ev.SourceIP, ev.TriggeredAt)
				}
			}
		}
	case "trap":
		events, err := d.store.ListTrapEvents(ctx, store.TrapEventFilter{ExcludeSelfTest: true})
		if err != nil {
			return time.Time{}, time.Time{}, nil, err
		}
		for _, ev := range events {
			if ev.ID == id && byAttacker(ev) {
				add(ev.SourceIP, ev.TriggeredAt)
				break
			}
		}
	case "attack":
		recs, err := d.store.ListEnforcementRecords(ctx, core.EnforcementFilter{})
		if err != nil {
			return time.Time{}, time.Time{}, nil, err
		}
		for _, rec := range recs {
			if rec.Attack() != id || rec.Wrong() || rec.Owner != nil || rec.Status == core.EnforcementRefused {
				continue
			}
			for _, src := range enforcementRecordSources(rec) {
				add(src, rec.CreatedAt)
				if rec.UpdatedAt.After(rec.CreatedAt) {
					add(src, rec.UpdatedAt)
				}
			}
		}
	case "action":
		rec, err := d.store.GetEnforcementRecord(ctx, id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return time.Time{}, time.Time{}, nil, err
		}
		if err == nil && !rec.Wrong() && rec.Owner == nil && rec.Status != core.EnforcementRefused {
			for _, src := range enforcementRecordSources(rec) {
				add(src, rec.CreatedAt)
				if rec.UpdatedAt.After(rec.CreatedAt) {
					add(src, rec.UpdatedAt)
				}
			}
		}
	}
	if len(addrs) == 0 || first.IsZero() {
		return time.Time{}, time.Time{}, nil, &dashboard.CodedError{
			Code: dashboard.CodeNoEvent,
			Err:  fmt.Errorf("app: unknown event %q", core.SanitizeUntrustedText(raw, 64)),
		}
	}
	return first.Add(-abuseEventMargin), last.Add(abuseEventMargin), addrs, nil
}

// records turns KYUU's own decoy uses and stored attack events into abuse records, together with all decoy tokens and host names to mask.
func (d *abuseDesk) records(ctx context.Context) (records []abuse.Record, tokens []string, names []string, err error) {
	decoys, err := d.store.ListTraps(ctx, "", false)
	if err != nil {
		return nil, nil, nil, err
	}
	byID := make(map[string]core.IssuedTrap, len(decoys))
	byToken := make(map[string]core.IssuedTrap, len(decoys))
	addName := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || raw == "localhost" {
			return
		}
		if _, err := netip.ParseAddr(raw); err != nil {
			names = append(names, raw)
		}
	}
	addToken := func(raw string) {
		raw = strings.TrimSpace(raw)
		if len(raw) >= 4 {
			tokens = append(tokens, raw)
		}
	}
	for _, t := range decoys {
		byID[t.ID] = t
		byToken[t.TokenID] = t
		addToken(t.TokenID)
		addToken(t.CredentialHint)
		if u, uerr := url.Parse(t.CallbackURL); uerr == nil {
			for seg := range strings.SplitSeq(u.Path, "/") {
				if len(seg) >= 8 && strings.ContainsAny(seg, "_-") {
					addToken(seg)
				}
			}
		}
		addName(t.Host)
		addName(t.TargetID)
	}

	trapEvents, err := d.store.ListTrapEvents(ctx, store.TrapEventFilter{ExcludeSelfTest: true})
	if err != nil {
		return nil, nil, nil, err
	}
	for _, ev := range trapEvents {
		addToken(ev.TokenID)
		addToken(ev.CredentialUsed)
		addName(ev.Host)
		if !byAttacker(ev) {
			continue
		}
		trap, ok := byID[ev.TrapID]
		if !ok {
			trap = byToken[ev.TokenID]
		}
		records = append(records, trapEventToRecord(ev, trap))
	}

	enfRecs, err := d.store.ListEnforcementRecords(ctx, core.EnforcementFilter{})
	if err != nil {
		return nil, nil, nil, err
	}
	for _, rec := range enfRecs {
		if rec.Wrong() || rec.Owner != nil || rec.Status == core.EnforcementRefused {
			continue
		}
		sources := enforcementRecordSources(rec)
		if len(sources) == 0 {
			continue
		}
		addName(rec.TargetID)
		attack := attackFromEnforcement(rec)
		for _, src := range sources {
			records = append(records, abuse.Record{
				At:      rec.CreatedAt,
				Address: src,
				Attack:  attack,
				Target:  "noted by the protection of my server: " + deedSummary(rec.Deed),
				In:      rec.Deed == core.DeedGotIn,
				Generic: true,
			})
		}
	}
	return records, tokens, names, nil
}

func (d *abuseDesk) hasRecords(ctx context.Context) bool {
	if events, err := d.store.ListTrapEvents(ctx, store.TrapEventFilter{ExcludeSelfTest: true}); err == nil {
		for _, ev := range events {
			if byAttacker(ev) {
				return true
			}
		}
	}
	if recs, err := d.store.ListEnforcementRecords(ctx, core.EnforcementFilter{Limit: 50}); err == nil {
		for _, rec := range recs {
			if !rec.Wrong() && rec.Owner == nil && rec.Status != core.EnforcementRefused && len(enforcementRecordSources(rec)) > 0 {
				return true
			}
		}
	}
	return false
}

// byAttacker says whether somebody at an address did ev who may be reported.
func byAttacker(ev core.TrapTriggerEvent) bool {
	if ev.SelfTest || ev.PublicScanner || ev.Kind == core.TrapEventSelfTest || ev.Kind == core.TrapEventPublicLeak {
		return false
	}
	if ev.Headers[core.LoginFromServerHeader] != "" { // it came through another server of the owner
		return false
	}
	_, err := core.ParseAddrOrPrefix(ev.SourceIP)
	return err == nil
}

func trapEventToRecord(ev core.TrapTriggerEvent, trap core.IssuedTrap) abuse.Record {
	method, sumPath := parseHTTPRequestSummary(ev.RequestSummary)
	route := strings.TrimSpace(ev.RoutePath)
	rec := abuse.Record{
		At:        ev.TriggeredAt,
		Address:   ev.SourceIP,
		UserAgent: ev.UserAgent,
		Host:      firstNonEmpty(ev.Host, trap.Host),
		Weak:      ev.Kind == core.TrapEventRecon,
	}
	switch {
	case strings.HasPrefix(route, "/"):
		rec.Method, rec.Target = cmp.Or(method, "-"), route
	case strings.HasPrefix(route, "postgres:") || strings.HasPrefix(route, "smtp:") || strings.HasPrefix(route, "ssh:"):
		proto, _, _ := strings.Cut(route, ":")
		rec.Target = "unauthorized login attempt (" + proto + ")"
	case method != "" && strings.HasPrefix(sumPath, "/"):
		rec.Method = method
		rec.Target = sumPath
	default:
		rec.Method, rec.Target = cmp.Or(method, "-"), "/<removed>"
	}
	switch {
	case strings.HasPrefix(route, "ssh:"):
		rec.Attack = core.AttackSSHLogin
	case ev.Kind == core.TrapEventIntrusion || ev.Kind == core.TrapEventExternalValueUsed:
		rec.Attack = core.AttackSecrets
	default:
		low := strings.ToLower(rec.Target)
		if strings.Contains(low, ".env") || strings.Contains(low, ".git") || strings.Contains(low, "config") ||
			strings.Contains(low, "backup") || strings.Contains(low, "cred") || strings.Contains(low, "secret") ||
			strings.Contains(low, "id_rsa") || strings.Contains(low, ".sql") {
			rec.Attack = core.AttackSecrets
		} else {
			rec.Attack = core.AttackScan
		}
	}
	return rec
}

func parseHTTPRequestSummary(summary string) (method, path string) {
	fields := strings.Fields(summary)
	for i, f := range fields {
		switch f {
		case "GET", "POST", "PUT", "DELETE", "HEAD", "PATCH", "OPTIONS":
			method = f
			if i+1 < len(fields) && strings.HasPrefix(fields[i+1], "/") {
				path = fields[i+1]
			}
			return method, path
		}
	}
	return "", ""
}

func enforcementRecordSources(rec core.EnforcementRecord) []string {
	if rec.Kind == "block_source" || rec.Kind == "block_sources" {
		return rec.Listed()
	}
	if rec.Kind != "waf_rule" {
		return nil
	}
	var rule struct {
		Predicate struct {
			SourceIPs   []string `json:"source_ips"`
			SourceCIDRs []string `json:"source_cidrs"`
		} `json:"predicate"`
	}
	if json.Unmarshal([]byte(rec.Candidate), &rule) != nil {
		return nil
	}
	var out []string
	for _, raw := range slices.Concat(rule.Predicate.SourceIPs, rule.Predicate.SourceCIDRs) {
		if _, err := core.ParseAddrOrPrefix(raw); err == nil && !slices.Contains(out, raw) {
			out = append(out, raw)
		}
	}
	return out
}

func attackFromEnforcement(rec core.EnforcementRecord) string {
	switch rec.Deed {
	case core.DeedGotIn, core.DeedPasswords:
		if strings.Contains(strings.ToLower(rec.Summary), "ssh") {
			return core.AttackSSHLogin
		}
		return core.AttackSiteLogin
	case core.DeedSecretsTaken, core.DeedSecrets, core.DeedDecoy:
		return core.AttackSecrets
	case core.DeedExploit:
		return core.AttackExploit
	case core.DeedProbes, core.DeedTurns:
		return core.AttackScan
	default:
		return core.AttackTool
	}
}

// deedSummary says no more than what the record has: it is no line of a log.
func deedSummary(deed core.Deed) string {
	switch deed {
	case core.DeedGotIn, core.DeedPasswords:
		return "repeated failed logins"
	case core.DeedSecretsTaken, core.DeedSecrets, core.DeedDecoy:
		return "unauthorized requests for credential files"
	case core.DeedExploit:
		return "web exploit requests"
	case core.DeedProbes, core.DeedTurns:
		return "automated vulnerability scan"
	case core.DeedFlood:
		return "high-rate request flood"
	default:
		return "automated attack traffic"
	}
}

func (d *abuseDesk) defaultWriter() AbuseWriter {
	if d.g.NoLLM || d.cfg == nil || !d.cfg.LLM.Enabled() {
		return nil
	}
	// Never block or prompt on a locked vault for an optional summary.
	var vault *security.Vault
	if strings.TrimSpace(d.cfg.LLM.APIKeyVaultRef) != "" {
		if knownPassphrase(d.g, d.cfg.Storage.VaultPath) == "" {
			return nil
		}
		g := d.g
		g.NonInteractive = true
		v, err := openExistingVault(g, d.cfg)
		if err != nil {
			return nil
		}
		vault = v
	}
	client, err := llm.NewClient(d.cfg.LLM, vault, d.g.HTTPClient)
	if err != nil || client == nil {
		return nil
	}
	return NewAbuseWriter(client)
}

func buildAbuseBrief(draft abuse.Draft) AbuseBrief {
	brief := AbuseBrief{Addresses: len(draft.Sources)}
	kindSet := make(map[string]bool)
	for _, s := range draft.Sources {
		brief.Lines += s.Count
		if brief.First.IsZero() || (!s.First.IsZero() && s.First.Before(brief.First)) {
			brief.First = s.First
		}
		if s.Last.After(brief.Last) {
			brief.Last = s.Last
		}
		for _, k := range s.Attacks {
			kindSet[k] = true
		}
	}
	brief.Kinds = slices.Sorted(maps.Keys(kindSet))
	for _, a := range draft.Attackers {
		for _, l := range a.Lines {
			if len(brief.Samples) >= maxAbuseBriefSamples {
				break
			}
			brief.Samples = append(brief.Samples, l)
		}
	}
	return brief
}

func callAbuseWriter(ctx context.Context, writer AbuseWriter, brief AbuseBrief, tokens []string) AbuseSummary {
	wctx, cancel := context.WithTimeout(ctx, abuseWriteTimeout)
	defer cancel()
	sum, err := writer.Summarize(wctx, brief)
	if err != nil {
		return AbuseSummary{}
	}
	return validateAbuseSummary(brief, sum, tokens)
}

// write puts the letter and the log lines of a report into the folder.
func (d *abuseDesk) write(folder string, draft abuse.Draft, rep *core.AbuseReport) error {
	where := ""
	if len(rep.To) > 0 {
		_, where, _ = strings.Cut(rep.To[0], "@")
	} else if u, err := url.Parse(rep.Form); err == nil {
		where = u.Hostname()
	}
	base := strconv.FormatInt(rep.ID, 10) + "-" + strings.ReplaceAll(where, ".", "-")
	rep.Letter, rep.Evidence = filepath.Join(folder, base+".txt"), filepath.Join(folder, base+"-log.txt")
	letter := draft.Letter(d.cfg.Abuse.Name, d.cfg.Abuse.From, filepath.Base(rep.Evidence))
	return errors.Join(
		os.WriteFile(rep.Letter, []byte(letter), 0o600),
		os.WriteFile(rep.Evidence, []byte(draft.Evidence()), 0o600))
}

// replace drops older waiting reports only when the new reports cover every source and time span of the older one.
// Prepared letters for one period therefore never throw away waiting letters from another period.
func (d *abuseDesk) replace(ctx context.Context, older, newer []core.AbuseReport) error {
	type span struct{ first, last time.Time }
	covered := make(map[string]span)
	for _, r := range newer {
		for _, s := range r.Sources {
			cur, ok := covered[s.Address]
			if !ok {
				covered[s.Address] = span{s.First, s.Last}
				continue
			}
			if s.First.Before(cur.first) {
				cur.first = s.First
			}
			if s.Last.After(cur.last) {
				cur.last = s.Last
			}
			covered[s.Address] = cur
		}
	}
	covers := func(s core.AbuseSource) bool {
		sp, ok := covered[s.Address]
		return ok && !sp.first.After(s.First) && !sp.last.Before(s.Last)
	}
	for _, r := range older {
		if r.Status == core.AbuseReady && !slices.ContainsFunc(r.Sources, func(s core.AbuseSource) bool { return !covers(s) }) {
			err := d.store.DropAbuseReport(ctx, r.ID)
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			if !changedByHand(r) {
				removeLetter(r)
			}
		}
	}
	return nil
}

// changedByHand reports whether somebody wrote in a letter after KYUU did.
func changedByHand(r core.AbuseReport) bool {
	letter, err1 := os.Stat(r.Letter)
	evidence, err2 := os.Stat(r.Evidence) // written right after the letter
	return err1 == nil && (err2 != nil || letter.ModTime().After(evidence.ModTime()))
}

// removeLetter removes the files of a report, and the folder with the last of them.
func removeLetter(r core.AbuseReport) {
	_ = os.Remove(r.Letter)
	_ = os.Remove(r.Evidence)
	_ = os.Remove(filepath.Dir(r.Letter)) // fails unless it is empty
}

// ours returns the addresses that KYUU must not report, and the names of the servers.
func (d *abuseDesk) ours(ctx context.Context) ([]netip.Prefix, []string, error) {
	allowed, err := d.cfg.Enforcement.ParsedAllowCIDRs()
	if err != nil {
		return nil, nil, err
	}
	ignored, err := d.cfg.AutoDefense.ParsedIgnoreCIDRs()
	if err != nil {
		return nil, nil, err
	}
	own := slices.Concat(allowed, ignored)
	add := func(raw string) {
		if p, err := core.ParseAddrOrPrefix(raw); err == nil {
			own = append(own, p)
		}
	}
	for _, a := range enforcementTargetAddrs(d.cfg.Targets) {
		add(a.String())
	}
	owners, err := d.store.Owners(ctx)
	if err != nil {
		return nil, nil, err
	}
	servers, err := serverOwners(d.store, d.cfg.Targets)(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, o := range append(owners, servers...) {
		if !o.Removed && o.How != core.SeenVisitors {
			add(o.Address)
		}
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				add(n.IP.String())
			}
		}
	}
	// Whoever runs this over SSH.
	if from := strings.Fields(os.Getenv("SSH_CONNECTION")); len(from) > 0 {
		add(from[0])
	}
	var names []string
	if host, err := os.Hostname(); err == nil && host != "localhost" {
		names = append(names, host)
	}
	for _, t := range d.cfg.Targets {
		if _, err := netip.ParseAddr(t.Host); err != nil && t.Host != "" && t.Host != "localhost" {
			names = append(names, t.Host)
		}
	}
	return own, names, nil
}

// letters reads the letters of the reports to send. It leaves out those for a form if no numbers were given.
func (d *abuseDesk) letters(ctx context.Context, opts AbuseOptions) ([]core.AbuseReport, []abuse.Mail, error) {
	all, err := d.store.ListAbuseReports(ctx)
	if err != nil {
		return nil, nil, err
	}
	var reports []core.AbuseReport
	var mails []abuse.Mail
	add := func(r core.AbuseReport) error {
		m, err := readLetter(r)
		if err != nil {
			return fmt.Errorf("app: report %d: %w", r.ID, err)
		}
		reports, mails = append(reports, r), append(mails, m)
		return nil
	}
	if opts.All {
		for _, r := range slices.Backward(all) {
			if r.Status == core.AbuseReady && r.Form == "" {
				if err := add(r); err != nil {
					return nil, nil, err
				}
			}
		}
		return reports, mails, nil
	}
	for _, id := range opts.IDs {
		i := slices.IndexFunc(all, func(r core.AbuseReport) bool { return r.ID == id })
		switch {
		case i < 0:
			return nil, nil, fmt.Errorf("app: there is no report %d", id)
		case all[i].Status.Reported():
			return nil, nil, fmt.Errorf("app: report %d went out already", id)
		case all[i].Form != "":
			return nil, nil, fmt.Errorf("app: report %d goes to a form, not to a mailbox: %s", id, all[i].Form)
		}
		if err := add(all[i]); err != nil {
			return nil, nil, err
		}
	}
	return reports, mails, nil
}

func readLetter(r core.AbuseReport) (abuse.Mail, error) {
	raw, err := readFileUpTo(r.Letter, maxLetterBytes)
	if err != nil {
		return abuse.Mail{}, err
	}
	m, err := abuse.ParseLetter(raw)
	if err != nil || r.Form != "" {
		return m, err
	}
	if len(m.To) == 0 {
		return m, errors.New("the letter goes to nobody")
	}
	m.Data, err = readFileUpTo(r.Evidence, 16*maxLetterBytes)
	return m, err
}

func readFileUpTo(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(raw)) > limit {
		err = fmt.Errorf("%s is larger than %d KB", path, limit>>10)
	}
	return raw, err
}

// mailer returns what sends letters. vault may be nil if none is needed.
func (d *abuseDesk) mailer(opts AbuseOptions, vault notifiers.SecretGetter) (*abuse.Mailer, error) {
	c := d.cfg.Abuse
	if missing := c.Missing(); len(missing) > 0 {
		return nil, fmt.Errorf("app: %s must be set in %s before a letter can leave", strings.Join(missing, ", "), d.g.configFile())
	}
	m := &abuse.Mailer{From: mail.Address{Name: c.Name, Address: c.From}, Helo: c.Helo}
	if c.EffectiveMethod() == core.AbuseBySMTP {
		password, err := notifiers.ResolveVaultSecret(vault, c.PasswordVaultRef)
		if err != nil {
			return nil, err
		}
		m.Server, m.User, m.Password = c.SMTP, c.User, password
	} else if c.DKIMSelector != "" {
		text, err := notifiers.ResolveVaultSecret(vault, cmp.Or(c.DKIMKeyVaultRef, abuseKeyName))
		if err != nil {
			return nil, err
		}
		key, err := abuse.ParseKey(text)
		if err != nil {
			return nil, err
		}
		_, domain, _ := strings.Cut(c.From, "@")
		m.Sign = &abuse.Signer{Domain: domain, Selector: c.DKIMSelector, Key: key}
	}
	if opts.Mailer != nil {
		opts.Mailer(m)
	}
	return m, nil
}

// send sends letters one after the other, and tells progress what became of each. actor is the person who agreed.
func (d *abuseDesk) send(ctx context.Context, m *abuse.Mailer, reports []core.AbuseReport, mails []abuse.Mail, actor string, pause time.Duration, progress func(core.AbuseReport)) ([]core.AbuseReport, error) {
	ledger, err := security.OpenLedger(d.cfg.Storage.LedgerPath)
	if err != nil {
		return nil, err
	}
	var out []core.AbuseReport
	unreached := 0 // letters in a row
	for i, r := range reports {
		if i > 0 {
			select {
			case <-ctx.Done():
				return out, ctx.Err()
			case <-time.After(cmp.Or(pause, abusePause)):
			}
		}
		claimed, err := d.store.ChangeAbuseReport(ctx, r.ID, []core.AbuseStatus{core.AbuseReady, core.AbuseRefused}, func(r *core.AbuseReport) {
			r.Status, r.To, r.SentAt, r.Answer = core.AbuseSending, mails[i].To, d.g.nowUTC(), ""
		})
		if errors.Is(err, store.ErrNotFound) {
			continue // somebody else sends it
		}
		if err != nil {
			return out, err
		}
		if _, err := ledger.Append("abuse.send", actor, strings.Join(mails[i].To, ", "), map[string]string{"report": strconv.FormatInt(r.ID, 10)}); err != nil {
			_, undo := d.settle(ctx, claimed.ID, core.AbuseReady, "")
			return out, errors.Join(err, undo)
		}
		answer, err := m.Send(ctx, mails[i])
		if unreached++; !errors.Is(err, abuse.ErrPort25) {
			unreached = 0
		}
		status := core.AbuseSent
		switch {
		case errors.Is(err, abuse.ErrUnsure):
			status, answer = core.AbuseSending, err.Error()
		case errors.Is(err, abuse.ErrRefused):
			status, answer = core.AbuseRefused, err.Error()
		case err != nil:
			status, answer = core.AbuseReady, err.Error()
		}
		done, settleErr := d.settle(context.WithoutCancel(ctx), r.ID, status, answer)
		if settleErr != nil {
			return out, settleErr
		}
		out = append(out, done)
		if progress != nil {
			progress(done)
		}
		if status == core.AbuseReady && (m.Server != "" || unreached == maxUnreached) { // the next would not leave either
			return out, fmt.Errorf("app: stopped after report %d: %w", r.ID, err)
		}
	}
	return out, nil
}

func (d *abuseDesk) settle(ctx context.Context, id int64, status core.AbuseStatus, answer string) (core.AbuseReport, error) {
	return d.store.ChangeAbuseReport(ctx, id, []core.AbuseStatus{core.AbuseSending}, func(r *core.AbuseReport) {
		r.Status, r.Answer = status, answer
		if !status.Reported() {
			r.SentAt = time.Time{}
		}
	})
}

// RunAbusePrepare writes letters about the attackers in the logs. It returns the result with a *PartialAuditError if it could
// not read a log.
func RunAbusePrepare(ctx context.Context, g GlobalOptions, opts AbuseOptions) (*AbusePrepared, error) {
	d, err := openAbuseDesk(g)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	out, err := d.prepare(ctx, opts)
	if out == nil {
		return nil, err
	}
	if g.JSON {
		return out, errors.Join(writeIndentedJSON(g.stdout(), out), err)
	}
	w := g.stdout()
	if len(out.Reports) == 0 {
		_, _ = fmt.Fprintln(w, " Nobody to report.")
	} else {
		printAbuseReports(w, out.Reports, g.nowUTC())
		_, _ = fmt.Fprintf(w, "\n The letters are in %s. You can change them there.\n Nothing was sent. To send: %s\n", out.Folder, g.commandLine("abuse", "send", "--all"))
	}
	if len(out.LeftOut) > 0 {
		_, _ = fmt.Fprintf(w, "\n Not reported:\n")
		for _, line := range leftOutLines(out.LeftOut) {
			_, _ = fmt.Fprintln(w, "  "+line)
		}
	}
	return out, err
}

var whyLeftOut = map[string]string{
	abuse.WhyOwn:      "your own",
	abuse.WhyProxy:    "a proxy in front of your server",
	abuse.WhySignedIn: "somebody logged in to the server from there. Look who that was first",
	abuse.WhyReported: "reported before",
	abuse.WhyNobody:   "the registry names nobody who takes reports",
	abuse.WhyNoAnswer: "the registry did not answer. Try again later",
	abuse.WhyTooMany:  "others did more (abuse.max_letters)",
}

// leftOutLines lists the addresses by reason, a few of each.
func leftOutLines(out []abuse.LeftOut) []string {
	const listed = 5
	byWhy := make(map[string][]string)
	var order []string
	for _, l := range out {
		if byWhy[l.Why] == nil {
			order = append(order, l.Why)
		}
		byWhy[l.Why] = append(byWhy[l.Why], l.Address)
	}
	var lines []string
	for _, why := range order {
		who := byWhy[why]
		text := strings.Join(who[:min(len(who), listed)], ", ")
		if more := len(who) - listed; more > 0 {
			text += fmt.Sprintf(" and %d more", more)
		}
		lines = append(lines, text+": "+whyLeftOut[why])
	}
	return lines
}

func printAbuseReports(w io.Writer, reports []core.AbuseReport, now time.Time) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, " ID\tSTATUS\tTO\tADDRESSES\tLAST SEEN\tNETWORK")
	for _, r := range reports {
		last := time.Time{}
		for _, s := range r.Sources {
			if s.Last.After(last) {
				last = s.Last
			}
		}
		who := r.Sources[0].Address
		if more := len(r.Sources) - 1; more > 0 {
			who += fmt.Sprintf(" +%d", more)
		}
		_, _ = fmt.Fprintf(tw, " %d\t%s\t%s\t%s\t%s\t%s\n", r.ID, abuseStatusText(r), cmp.Or(strings.Join(r.To, ", "), r.Form), who, last.Local().Format("2006-01-02 15:04"), r.Network)
	}
	_ = tw.Flush()
}

func abuseStatusText(r core.AbuseReport) string {
	switch r.Status {
	case core.AbuseSent:
		return "sent " + r.SentAt.Local().Format("2006-01-02")
	case core.AbuseByHand:
		return "reported " + r.SentAt.Local().Format("2006-01-02")
	case core.AbuseSending:
		return "sent, no answer"
	case core.AbuseReady:
		if r.Answer != "" {
			return "ready, failed before"
		}
		if r.Form != "" {
			return "ready, for a form"
		}
	}
	return string(r.Status)
}

// RunAbuseList lists the reports, the newest first.
func RunAbuseList(ctx context.Context, g GlobalOptions) ([]core.AbuseReport, error) {
	d, err := openAbuseDesk(g)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	reports, err := d.store.ListAbuseReports(ctx)
	switch {
	case err != nil:
		return nil, err
	case g.JSON:
		return reports, writeIndentedJSON(g.stdout(), reports)
	case len(reports) == 0:
		_, _ = fmt.Fprintf(g.stdout(), " No reports. To look for attackers: %s\n", g.commandLine("abuse", "prepare"))
	default:
		printAbuseReports(g.stdout(), reports, g.nowUTC())
	}
	return reports, nil
}

// RunAbuseShow prints a letter as it would leave.
func RunAbuseShow(ctx context.Context, g GlobalOptions, id int64) (*core.AbuseReport, error) {
	d, err := openAbuseDesk(g)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	reports, err := d.store.ListAbuseReports(ctx)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(reports, func(r core.AbuseReport) bool { return r.ID == id })
	if i < 0 {
		return nil, fmt.Errorf("app: there is no report %d", id)
	}
	r := &reports[i]
	raw, err := readFileUpTo(r.Letter, maxLetterBytes)
	if err != nil {
		return r, err
	}
	if g.JSON {
		return r, writeIndentedJSON(g.stdout(), struct {
			*core.AbuseReport
			Text string `json:"text"`
		}{r, string(raw)})
	}
	_, err = fmt.Fprintf(g.stdout(), "%s\n(%s)\n", raw, r.Letter)
	return r, err
}

// RunAbuseSend sends the letters that opts names after a person has agreed.
func RunAbuseSend(ctx context.Context, g GlobalOptions, opts AbuseOptions) ([]core.AbuseReport, error) {
	d, err := openAbuseDesk(g)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	reports, mails, err := d.letters(ctx, opts)
	if err != nil {
		return nil, err
	}
	if len(reports) == 0 {
		return nil, fmt.Errorf("app: no letter is ready. To prepare them: %s", g.commandLine("abuse", "prepare"))
	}
	if missing := d.cfg.Abuse.Missing(); len(missing) > 0 {
		_, err := d.mailer(opts, nil)
		return nil, err
	}
	if !g.Yes {
		if g.NonInteractive || g.JSON {
			return nil, ErrNotConfirmed
		}
		w := g.stdout()
		for i, r := range reports {
			_, _ = fmt.Fprintf(w, " %d  %s\n    %s\n", r.ID, strings.Join(mails[i].To, ", "), mails[i].Subject)
		}
		via := "straight to their mail servers"
		if d.cfg.Abuse.EffectiveMethod() == core.AbuseBySMTP {
			via = "through " + d.cfg.Abuse.SMTP
		}
		_, _ = fmt.Fprintf(w, "\n From %s <%s>, %s. A letter cannot be called back.\n Send %d? [y/N] ", d.cfg.Abuse.Name, d.cfg.Abuse.From, via, len(reports))
		answer, _ := bufio.NewReader(g.stdin()).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
			return nil, ErrNotConfirmed
		}
	}
	vault, err := openExistingVault(g, d.cfg)
	if err != nil {
		return nil, err
	}
	m, err := d.mailer(opts, vault)
	if err != nil {
		return nil, err
	}
	show := func(r core.AbuseReport) {
		if !g.JSON {
			_, _ = fmt.Fprintf(g.stdout(), " %d  %-9s  %s  %s\n", r.ID, r.Status, strings.Join(r.To, ", "), r.Answer)
		}
	}
	sent, err := d.send(ctx, m, reports, mails, EnforceOptions{}.actor(), opts.Pause, show)
	if g.JSON && sent != nil {
		err = errors.Join(writeIndentedJSON(g.stdout(), sent), err)
	}
	if err == nil && slices.ContainsFunc(sent, func(r core.AbuseReport) bool { return r.Status != core.AbuseSent }) {
		err = errors.New("app: not every letter arrived")
	}
	return sent, err
}

// mark records that a person reported the attackers in another way, or drops the reports.
func (d *abuseDesk) mark(ctx context.Context, ids []int64, drop bool) error {
	reports, err := d.store.ListAbuseReports(ctx)
	if err != nil {
		return err
	}
	for _, id := range ids {
		var err error
		if drop {
			err = d.store.DropAbuseReport(ctx, id)
			if i := slices.IndexFunc(reports, func(r core.AbuseReport) bool { return r.ID == id }); i >= 0 && err == nil {
				removeLetter(reports[i])
			}
		} else {
			_, err = d.store.ChangeAbuseReport(ctx, id, []core.AbuseStatus{core.AbuseReady, core.AbuseRefused}, func(r *core.AbuseReport) {
				r.Status, r.SentAt, r.Answer = core.AbuseByHand, d.g.nowUTC(), ""
			})
		}
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("app: there is no report %d that waits", id)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// RunAbuseMark records that a person reported the attackers in another way, or drops the reports.
func RunAbuseMark(ctx context.Context, g GlobalOptions, ids []int64, drop bool) error {
	d, err := openAbuseDesk(g)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.mark(ctx, ids, drop); err != nil {
		return err
	}
	_, err = RunAbuseList(ctx, g)
	return err
}

// RunAbuseCheck looks whether letters can leave. With NewKey it makes a DKIM key first.
func RunAbuseCheck(ctx context.Context, g GlobalOptions, opts AbuseOptions) ([]abuse.Check, error) {
	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		return nil, err
	}
	d := &abuseDesk{g: g, cfg: cfg}
	vault, err := OpenVaultIfNeeded(g, cfg, opts.NewKey)
	if err != nil {
		return nil, err
	}
	if opts.NewKey {
		if cfg.Abuse.DKIMSelector == "" {
			return nil, fmt.Errorf("app: set abuse.dkim_selector in %s first, for example to %s", g.configFile(), abuseSelector)
		}
		name := cmp.Or(cfg.Abuse.DKIMKeyVaultRef, abuseKeyName)
		if old, err := vault.Get(name); err == nil && old != "" {
			return nil, fmt.Errorf("app: the vault has a key %q already. To make another: %s", name, g.commandLine("vault", "delete", name))
		}
		key, err := abuse.NewKey()
		if err != nil {
			return nil, err
		}
		if err := vault.Set(name, key); err != nil {
			return nil, err
		}
	}
	m, err := d.mailer(opts, vault)
	if err != nil {
		return nil, err
	}
	checks := m.Check(ctx)
	if g.JSON {
		if err := writeIndentedJSON(g.stdout(), checks); err != nil {
			return checks, err
		}
	} else {
		w := g.stdout()
		for _, c := range checks {
			mark := "✓"
			if !c.OK {
				mark = "✗"
			}
			_, _ = fmt.Fprintf(w, " %s %-8s  %s\n", mark, c.Part, c.Detail)
			if !c.OK && c.Record[0] != "" {
				_, _ = fmt.Fprintf(w, "   TXT record to set: %s\n   %s\n", c.Record[0], c.Record[1])
			}
		}
	}
	if !abuse.Ready(checks) {
		return checks, errors.New("app: letters cannot leave yet, or most networks would not take them")
	}
	return checks, nil
}
