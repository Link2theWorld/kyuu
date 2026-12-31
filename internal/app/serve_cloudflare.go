package app

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/wording"
)

const (
	cloudflareReadTokenRef = "cloudflare_read_token"
	cloudflareWAFTokenRef  = "cloudflare_waf_token"
)

var (
	// cloudflareRefreshInterval bounds how often kyuu serve refreshes Cloudflare attack aggregates between audits.
	cloudflareRefreshInterval = 15 * time.Minute
	cloudflareRefreshTimeout  = 30 * time.Second

	// consoleWAFApprovers are the Web Console identities from dashboard/auth.go.
	consoleWAFApprovers = []string{"web:session", "web:bearer", "web:loopback"}
	cfZoneIDRe          = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// cloudflareDesk connects and removes Cloudflare from the Web Console, sharing vault, locking and restart with serverDesk.
type cloudflareDesk struct {
	*setupDesk
	tryMu sync.Mutex
}

func (d *cloudflareDesk) CloudflareSetup() dashboard.CloudflareSetup {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := dashboard.CloudflareSetup{
		Passphrase: d.key.asks(d.cfg.Storage.VaultPath),
		Connected:  d.cfg.Cloudflare.Enabled,
		Zones:      []dashboard.CloudflareZoneChoice{},
		WAFEnabled: d.cfg.Cloudflare.WAF.Enabled,
		WAFZoneID:  strings.TrimSpace(d.cfg.Cloudflare.WAF.ZoneID),
	}
	if !d.cfg.Cloudflare.Enabled {
		return out
	}
	byID := make(map[string]dashboard.CloudflareZoneChoice)
	if stored, err := d.st.ListCloudflareZones(context.Background()); err == nil {
		for _, z := range stored {
			byID[z.ZoneID] = dashboard.CloudflareZoneChoice{ID: z.ZoneID, Name: firstNonEmpty(z.ZoneName, z.ZoneID), Plan: z.Plan}
		}
	}
	if len(d.cfg.Cloudflare.ZoneIDs) > 0 {
		for _, zid := range d.cfg.Cloudflare.ZoneIDs {
			zid = strings.TrimSpace(zid)
			if zid == "" {
				continue
			}
			if z, ok := byID[zid]; ok {
				out.Zones = append(out.Zones, z)
			} else {
				out.Zones = append(out.Zones, dashboard.CloudflareZoneChoice{ID: zid, Name: zid})
			}
		}
		return out
	}
	for _, z := range byID {
		out.Zones = append(out.Zones, z)
	}
	return out
}

func (d *cloudflareDesk) apiBaseURL(cfg *core.Config) string {
	if cfg != nil && strings.TrimSpace(cfg.Cloudflare.APIBaseURL) != "" {
		return strings.TrimSpace(cfg.Cloudflare.APIBaseURL)
	}
	return strings.TrimSpace(d.cfg.Cloudflare.APIBaseURL)
}

func codedCloudflareCheckError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, cloudflare.ErrTokenInvalid):
		return &dashboard.CodedError{Code: dashboard.CodeCFToken, Err: err}
	case errors.Is(err, cloudflare.ErrReadTokenCanWrite):
		return &dashboard.CodedError{Code: dashboard.CodeCFWriteToken, Err: err}
	case errors.Is(err, cloudflare.ErrWAFPermissionMissing):
		return &dashboard.CodedError{Code: dashboard.CodeCFWAFPerm, Err: err}
	default:
		return &dashboard.CodedError{Code: dashboard.CodeCFUnreachable, Err: err}
	}
}

// CheckCloudflare verifies a token against Cloudflare without storing anything.
func (d *cloudflareDesk) CheckCloudflare(ctx context.Context, req dashboard.CloudflareCheckRequest) (dashboard.CloudflareCheckResult, error) {
	token := strings.TrimSpace(req.Token)
	if token == "" {
		return dashboard.CloudflareCheckResult{}, &dashboard.CodedError{Code: dashboard.CodeCFToken, Err: cloudflare.ErrTokenInvalid}
	}
	checkCtx, cancel := context.WithTimeout(ctx, cloudflareRefreshTimeout)
	defer cancel()

	d.mu.Lock()
	baseURL := d.apiBaseURL(nil)
	d.mu.Unlock()

	if strings.EqualFold(strings.TrimSpace(req.Role), "waf") {
		missing, err := cloudflare.CheckWAFToken(checkCtx, baseURL, token, strings.TrimSpace(req.ZoneID), d.g.HTTPClient)
		if err != nil {
			return dashboard.CloudflareCheckResult{}, codedCloudflareCheckError(err)
		}
		return dashboard.CloudflareCheckResult{Zones: []dashboard.CloudflareZoneChoice{}, Missing: missing}, nil
	}

	res, err := cloudflare.CheckReadToken(checkCtx, baseURL, token, d.g.HTTPClient)
	if err != nil {
		return dashboard.CloudflareCheckResult{}, codedCloudflareCheckError(err)
	}
	out := dashboard.CloudflareCheckResult{
		Zones:   make([]dashboard.CloudflareZoneChoice, 0, len(res.Zones)),
		Missing: append([]string{}, res.Missing...),
	}
	for _, z := range res.Zones {
		out.Zones = append(out.Zones, dashboard.CloudflareZoneChoice{ID: z.ID, Name: z.Name, Plan: z.Plan})
	}
	return out, nil
}

func cleanZoneIDs(raw []string) ([]string, error) {
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, id := range raw {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		if !cfZoneIDRe.MatchString(id) {
			return nil, &dashboard.CodedError{Code: dashboard.CodeCFNoZones, Err: fmt.Errorf("app: invalid Cloudflare zone ID %q", id)}
		}
		seen[id] = true
		out = append(out, id)
	}
	if len(out) == 0 {
		return nil, &dashboard.CodedError{Code: dashboard.CodeCFNoZones, Err: errors.New("app: select at least one Cloudflare zone")}
	}
	return out, nil
}

// SaveCloudflare verifies any supplied tokens, stores them in the vault under fixed names, updates only the
// chosen Cloudflare fields in kyuu.yaml, and restarts kyuu serve with the new configuration.
func (d *cloudflareDesk) SaveCloudflare(ctx context.Context, req dashboard.CloudflareSaveRequest) error {
	zoneIDs, err := cleanZoneIDs(req.ZoneIDs)
	if err != nil {
		return err
	}
	readToken := strings.TrimSpace(req.ReadToken)
	wafToken := strings.TrimSpace(req.WAFToken)
	wafZoneID := strings.TrimSpace(req.WAFZoneID)

	if wafToken != "" {
		if wafZoneID == "" || !cfZoneIDRe.MatchString(wafZoneID) {
			return &dashboard.CodedError{Code: dashboard.CodeCFNoZones, Err: errors.New("app: choose one zone for Cloudflare blocking")}
		}
		if readToken != "" && subtle.ConstantTimeCompare([]byte(readToken), []byte(wafToken)) == 1 {
			return &dashboard.CodedError{Code: dashboard.CodeCFSameToken, Err: cloudflare.ErrSeparateWAFTokenRequired}
		}
	}

	d.mu.Lock()
	cfg, _, err := initConfig(d.g.configFile())
	baseURL := d.apiBaseURL(&cfg)
	d.mu.Unlock()
	if err != nil {
		return err
	}
	if readToken == "" && (!cfg.Cloudflare.Enabled || strings.TrimSpace(cfg.Cloudflare.ReadOnlyTokenVaultRef) == "") {
		return &dashboard.CodedError{Code: dashboard.CodeCFToken, Err: cloudflare.ErrTokenInvalid}
	}

	// Without the lock: Cloudflare may take a while to answer, and the page needs the lock.
	checkCtx, cancel := context.WithTimeout(ctx, cloudflareRefreshTimeout)
	defer cancel()
	if readToken != "" {
		if _, err := cloudflare.CheckReadToken(checkCtx, baseURL, readToken, d.g.HTTPClient); err != nil {
			return codedCloudflareCheckError(err)
		}
	}
	if wafToken != "" {
		missing, err := cloudflare.CheckWAFToken(checkCtx, baseURL, wafToken, wafZoneID, d.g.HTTPClient)
		if err != nil {
			return codedCloudflareCheckError(err)
		}
		if len(missing) > 0 {
			return &dashboard.CodedError{Code: dashboard.CodeCFWAFPerm, Err: cloudflare.ErrWAFPermissionMissing}
		}
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if cfg, _, err = initConfig(d.g.configFile()); err != nil { // somebody can have changed it meanwhile
		return err
	}
	existingReadRef := strings.TrimSpace(cfg.Cloudflare.ReadOnlyTokenVaultRef)
	vault, err := d.key.open(&cfg, req.Passphrase, true)
	if err != nil {
		return err
	}
	if readToken == "" {
		storedRead, gErr := vault.Get(existingReadRef)
		if gErr != nil || strings.TrimSpace(storedRead) == "" {
			return &dashboard.CodedError{Code: dashboard.CodeCFToken, Err: cloudflare.ErrTokenInvalid}
		}
		if wafToken != "" && subtle.ConstantTimeCompare([]byte(strings.TrimSpace(storedRead)), []byte(wafToken)) == 1 {
			return &dashboard.CodedError{Code: dashboard.CodeCFSameToken, Err: cloudflare.ErrSeparateWAFTokenRequired}
		}
	}

	if readToken != "" {
		if err := vault.Set(cloudflareReadTokenRef, readToken); err != nil {
			return err
		}
		cfg.Cloudflare.ReadOnlyTokenVaultRef = cloudflareReadTokenRef
	} else if existingReadRef == "" {
		cfg.Cloudflare.ReadOnlyTokenVaultRef = cloudflareReadTokenRef
	}

	cfg.Cloudflare.Enabled = true
	cfg.Cloudflare.ZoneIDs = zoneIDs
	cfg.Cloudflare.SecurityEvents.Enabled = true

	if wafToken != "" {
		if err := vault.Set(cloudflareWAFTokenRef, wafToken); err != nil {
			return err
		}
		cfg.Cloudflare.WAF.Enabled = true
		cfg.Cloudflare.WAF.ZoneID = wafZoneID
		cfg.Cloudflare.WAF.WAFTokenVaultRef = cloudflareWAFTokenRef
		for _, id := range consoleWAFApprovers {
			if !slices.Contains(cfg.Cloudflare.WAF.AllowedApprovers, id) {
				cfg.Cloudflare.WAF.AllowedApprovers = append(cfg.Cloudflare.WAF.AllowedApprovers, id)
			}
		}
	}

	if err := core.SaveConfig(d.g.configFile(), &cfg); err != nil {
		return err
	}
	return d.restartWithConfig()
}

func hasOpenCloudflareRules(ctx context.Context, st *store.Store, cfg *core.Config) (bool, error) {
	open, err := st.ListEnforcementRecords(ctx, core.EnforcementFilter{})
	if err != nil {
		return false, err
	}
	for _, r := range open {
		if !r.Open() {
			continue
		}
		if slices.Contains(r.Channels, containment.LegEdge) || r.TargetID == "cloudflare" ||
			(r.Kind == string(containment.ActionWAFRule) && !containment.LocalWAFRule(r)) {
			return true, nil
		}
	}
	if cfg != nil {
		if rules, rErr := loadWAFRuleRecords(cfg); rErr != nil {
			return true, nil // fail closed when the rule list cannot be read
		} else if len(rules) > 0 {
			return true, nil
		}
		if pending, pErr := loadPendingWAFRules(cfg); pErr != nil {
			return true, nil
		} else if len(pending) > 0 {
			return true, nil
		}
	}
	return false, nil
}

// RemoveCloudflare removes the Cloudflare connection from kyuu.yaml and deletes its tokens from the vault.
// It is refused while any KYUU rule is still in effect on Cloudflare.
func (d *cloudflareDesk) RemoveCloudflare(ctx context.Context, req dashboard.CloudflareRemoveRequest) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	file := d.g.configFile()
	cfg, err := core.LoadConfig(file)
	if err != nil {
		return err
	}
	if !cfg.Cloudflare.Enabled {
		return errors.New("app: Cloudflare is not connected")
	}
	if active, err := hasOpenCloudflareRules(ctx, d.st, cfg); err != nil {
		return err
	} else if active {
		return &dashboard.CodedError{Code: dashboard.CodeCFHasBlocks, Err: errors.New("app: KYUU still has an active rule on Cloudflare")}
	}

	refs := []string{
		cfg.Cloudflare.ReadOnlyTokenVaultRef,
		cfg.Cloudflare.WAF.WAFTokenVaultRef,
		cfg.Cloudflare.WAF.IPList.TokenVaultRef,
		cfg.Cloudflare.WAF.UnderAttack.TokenVaultRef,
		cloudflareReadTokenRef,
		cloudflareWAFTokenRef,
	}

	var vault *security.Vault
	if _, statErr := os.Stat(cfg.Storage.VaultPath); statErr == nil {
		if vault, err = d.key.open(cfg, req.Passphrase, false); err != nil {
			return err
		}
	}

	// Preserve unrelated Cloudflare sub-settings such as CrowdSec if configured.
	crowdsec := cfg.Cloudflare.CrowdSec
	cfg.Cloudflare = core.CloudflareConfig{CrowdSec: crowdsec}
	if err := core.SaveConfig(file, cfg); err != nil {
		return err
	}

	if vault != nil {
		seen := make(map[string]bool, len(refs))
		for _, ref := range refs {
			ref = strings.TrimSpace(ref)
			if ref == "" || seen[ref] {
				continue
			}
			seen[ref] = true
			if err := vault.Delete(ref); err != nil && !errors.Is(err, security.ErrSecretNotFound) {
				return err
			}
		}
	}
	zones, err := d.st.ListCloudflareZones(ctx)
	if err != nil {
		return err
	}
	if err := dropPictures(picturesDir(cfg), zones); err != nil {
		return err
	}
	if err := d.st.ClearCloudflareEdge(ctx); err != nil {
		return err
	}
	if err := d.clearUnusedAuditState(ctx, cfg); err != nil {
		return err
	}
	return d.restartWithConfig()
}

// picturesDir holds the pictures of the home pages. The Mac app writes to the same folder, see desktop/macos/main.swift.
func picturesDir(cfg *core.Config) string {
	return filepath.Join(filepath.Dir(cfg.Storage.DBPath), "pictures")
}

// dropPictures removes the pictures of the zones and nothing else: next to a database in the home folder of a person,
// the folder can be the one with their own pictures.
func dropPictures(dir string, zones []store.CloudflareZoneStatus) error {
	root, err := os.OpenRoot(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	for _, z := range zones {
		if err := root.Remove(z.ZoneName + ".jpg"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// cloudflareRefresher periodically fetches Cloudflare firewallEventsAdaptive aggregates into SQLite.
// Failures are recorded per zone and logged, and never fail an audit.
type cloudflareRefresher struct {
	g       GlobalOptions
	cfg     *core.Config
	vault   *security.Vault
	st      *store.Store
	say     func(string)
	changed func()

	mu          sync.Mutex
	lastAttempt time.Time
}

// refresh does nothing on nil, which is a serve without Cloudflare.
func (r *cloudflareRefresher) refresh(ctx context.Context, force bool) {
	if r != nil {
		r.refreshWithStore(ctx, r.st, force)
	}
}

func (r *cloudflareRefresher) refreshWithStore(ctx context.Context, st *store.Store, force bool) {
	if r == nil || r.cfg == nil || !r.cfg.Cloudflare.Enabled || st == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.g.nowUTC().Truncate(time.Second)
	if !force && !r.lastAttempt.IsZero() && now.Sub(r.lastAttempt) < cloudflareRefreshInterval {
		return
	}
	r.lastAttempt = now

	reqCtx, cancel := context.WithTimeout(ctx, cloudflareRefreshTimeout)
	defer cancel()

	recordFailure := func(zoneID, zoneName, plan string, err error) {
		why := cloudflareErrorWhy(err)
		if zoneID != "" {
			_ = st.RecordCloudflareZoneError(ctx, store.CloudflareZoneStatus{ZoneID: zoneID, ZoneName: zoneName, Plan: plan}, why, err.Error(), now)
		}
		if r.say != nil {
			label := firstNonEmpty(zoneName, zoneID, "cloudflare")
			r.say(" KYUU serve · cloudflare · " + core.SanitizeUntrustedText(label, 80) + " · " + core.SanitizeUntrustedText(err.Error(), 180))
		}
	}

	ref := strings.TrimSpace(r.cfg.Cloudflare.ReadOnlyTokenVaultRef)
	if r.vault == nil || ref == "" {
		err := cloudflare.ErrVaultRequired
		for _, zid := range r.cfg.Cloudflare.ZoneIDs {
			recordFailure(strings.TrimSpace(zid), "", "", err)
		}
		return
	}
	token, err := r.vault.Get(ref)
	if err != nil || strings.TrimSpace(token) == "" {
		if err == nil {
			err = errors.New("cloudflare: empty read-only token in vault")
		}
		for _, zid := range r.cfg.Cloudflare.ZoneIDs {
			recordFailure(strings.TrimSpace(zid), "", "", err)
		}
		return
	}
	token = strings.TrimSpace(token)

	storedZones, _ := st.ListCloudflareZones(ctx)
	prevByID := make(map[string]store.CloudflareZoneStatus, len(storedZones))
	for _, z := range storedZones {
		prevByID[z.ZoneID] = z
	}

	zones, err := cloudflare.FetchZones(reqCtx, r.cfg.Cloudflare.APIBaseURL, token, r.cfg.Cloudflare.ZoneIDs, r.g.HTTPClient)
	if err != nil {
		if len(r.cfg.Cloudflare.ZoneIDs) > 0 {
			for _, zid := range r.cfg.Cloudflare.ZoneIDs {
				zid = strings.TrimSpace(zid)
				prev := prevByID[zid]
				recordFailure(zid, prev.ZoneName, prev.Plan, err)
			}
		} else if len(storedZones) > 0 {
			for _, prev := range storedZones {
				recordFailure(prev.ZoneID, prev.ZoneName, prev.Plan, err)
			}
		} else {
			recordFailure("", "cloudflare", "", err)
		}
		if r.changed != nil {
			r.changed()
		}
		return
	}

	// Stay inside Cloudflare Free plan's 24h firewallEventsAdaptive lookback limit.
	maxLookback := now.Add(-23*time.Hour - 55*time.Minute)
	for _, z := range zones {
		if reqCtx.Err() != nil {
			recordFailure(z.ID, z.Name, z.Plan, reqCtx.Err())
			continue
		}
		since := maxLookback
		if prev, ok := prevByID[z.ID]; ok && !prev.LastReadAt.IsZero() {
			if candidate := prev.LastReadAt.Add(-10 * time.Minute); candidate.After(maxLookback) && candidate.Before(now) {
				since = candidate
			}
		}
		events, capped, err := cloudflare.FetchFirewallEvents(reqCtx, r.cfg.Cloudflare.APIBaseURL, token, z.ID, since, now, r.g.HTTPClient)
		if err != nil {
			recordFailure(z.ID, z.Name, z.Plan, err)
			continue
		}
		batch := make([]store.CloudflareEdgeEvent, 0, len(events))
		for _, ev := range events {
			batch = append(batch, store.CloudflareEdgeEvent{
				RayID:    ev.RayID,
				ClientIP: ev.ClientIP,
				Country:  ev.Country,
				At:       ev.At,
				Action:   ev.Action,
				Bucket:   cloudflare.ClassifyFirewallAction(ev.Action),
				Source:   ev.Source,
				Path:     ev.Path,
				RuleID:   ev.RuleID,
			})
		}
		if err := st.RecordCloudflareEdgeBatch(ctx, store.CloudflareZoneStatus{
			ZoneID: z.ID, ZoneName: z.Name, Plan: z.Plan, Since: since,
		}, batch, capped, now); err != nil {
			recordFailure(z.ID, z.Name, z.Plan, err)
		}
	}
	if r.changed != nil {
		r.changed()
	}
}

func cloudflareErrorWhy(err error) string {
	if err == nil {
		return ""
	}
	text := err.Error()
	lower := strings.ToLower(text)
	switch {
	case strings.Contains(lower, "not authorized") || strings.Contains(lower, "analytics: read") || strings.Contains(lower, "http 403"):
		return "permission"
	case strings.Contains(lower, "http 429") || strings.Contains(lower, "rate limit") || strings.Contains(lower, "too many"):
		return "unreachable"
	}
	return wording.MissReason(text)
}
