package identity

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

const (
	// ModuleID is the canonical Module 2 identity identifier.
	ModuleID = "module-2-identity"

	RuleOrphanSSHKeyPrivileged    = "identity.orphan_ssh_key_privileged"
	RuleOrphanSSHKey              = "identity.orphan_ssh_key"
	RuleNopasswdSudoLegacyAccount = "identity.nopasswd_sudo_legacy_account"
	RuleLegacyAccountNaming       = "identity.legacy_account_naming"
	RuleStaleAccount              = "identity.stale_account"
	RuleNoTrustBaseline           = "identity.no_trust_baseline"

	StaleAccountWarningDays = 60
	StaleAccountHighDays    = 90
)

// DefaultRules returns all deterministic Module 2 account and SSH key rules.
func DefaultRules() []core.Rule {
	return []core.Rule{
		core.RuleFunc{
			RuleID:     RuleOrphanSSHKeyPrivileged,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateOrphanSSHKeys(eval, true)
			},
		},
		core.RuleFunc{
			RuleID:     RuleOrphanSSHKey,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateOrphanSSHKeys(eval, false)
			},
		},
		core.RuleFunc{
			RuleID:     RuleNoTrustBaseline,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateNoTrustBaseline(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleNopasswdSudoLegacyAccount,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateNopasswdSudo(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleLegacyAccountNaming,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateLegacyAccounts(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleStaleAccount,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateStaleAccounts(eval)
			},
		},
	}
}

// RegisterRules registers all deterministic Module 2 identity rules into reg.
func RegisterRules(reg *core.Registry) error {
	if reg == nil {
		return fmt.Errorf("identity: nil registry")
	}
	for _, r := range DefaultRules() {
		if _, exists := reg.Rule(r.ID()); exists {
			continue
		}
		if err := reg.RegisterRule(r); err != nil {
			return err
		}
	}
	return nil
}

// RegisterAll registers GitHubKeysCollector and all Module 2 identity rules into reg.
func RegisterAll(reg *core.Registry, trust core.TrustConfig, transport http.RoundTripper) error {
	if reg == nil {
		return fmt.Errorf("identity: nil registry")
	}
	if _, exists := reg.Collector(CollectorIDGitHubKeys); !exists {
		if err := reg.RegisterCollector(NewGitHubKeysCollector(trust, transport)); err != nil {
			return err
		}
	}
	return RegisterRules(reg)
}

type userRecord struct {
	targetID          string
	username          string
	uid               int
	hasUID            bool
	gid               int
	home              string
	shell             string
	groups            []string
	interactiveShell  bool
	forcedCommandOnly bool
	nopasswd          bool
	sudoAll           bool
	sudoersFile       string
	lastLoginAt       string
	inactiveDays      *int
	historyDays       *int
}

type authKeyRecord struct {
	targetID      string
	username      string
	path          string
	keyType       string
	publicKey     string
	fingerprint   string
	comment       string
	forcedCommand string
	expiryTime    string
}

// cloudRefusal matches the command that images for the cloud put before the key on root: it tells a visitor to log in as
// another user, and ends.
var cloudRefusal = regexp.MustCompile(`^echo 'Please login as the user "[\w.-]+" rather than the user "[\w.-]+"\.?';\s*echo;\s*sleep \d+(?:;\s*exit \d+)?$`)

// opensNothing reports whether a key gives nobody a shell: it is past its end, or the image of the cloud refuses it.
func (k authKeyRecord) opensNothing(now time.Time) bool {
	if end, _, _ := strings.Cut(strings.ToUpper(k.expiryTime), "Z"); len(end) == 8 || len(end) == 12 || len(end) == 14 {
		// The time may be that of the zone of the server.
		if t, err := time.Parse("20060102150405"[:len(end)], end); err == nil && now.After(t.Add(24*time.Hour)) {
			return true
		}
	}
	return cloudRefusal.MatchString(strings.TrimSpace(k.forcedCommand))
}

type sshExposure struct {
	present      bool
	bindAddress  string
	port         int
	reachability core.Reachability
}

type trustedKeySet struct {
	fingerprints map[string]bool
	normPubKeys  map[string]bool
}

func buildTrustedKeySet(eval core.EvalContext) trustedKeySet {
	ts := trustedKeySet{
		fingerprints: make(map[string]bool),
		normPubKeys:  make(map[string]bool),
	}
	registerKey := func(pubKey, fp string) {
		if trimmedFP := strings.TrimSpace(fp); trimmedFP != "" {
			ts.fingerprints[trimmedFP] = true
		}
		if trimmedPub := strings.TrimSpace(pubKey); trimmedPub != "" {
			norm := NormalizePublicKey(trimmedPub)
			if norm != "" {
				ts.normPubKeys[norm] = true
			}
			if parsed, err := ParseSSHPublicKey(trimmedPub); err == nil {
				if parsed.NormalizedKey != "" {
					ts.normPubKeys[parsed.NormalizedKey] = true
				}
				if parsed.Fingerprint != "" {
					ts.fingerprints[parsed.Fingerprint] = true
				}
			}
		}
	}

	for _, f := range eval.FactsOfKind(FactKindTrustedGitHubKey) {
		registerKey(strVal(f.Data, "public_key"), strVal(f.Data, "fingerprint"))
	}
	if eval.Config != nil {
		for _, fp := range eval.Config.Trust.TrustedSSHKeyFingerprints {
			registerKey("", fp)
		}
		for _, pub := range eval.Config.Trust.TrustedSSHPublicKeys {
			registerKey(pub, "")
		}
	}
	return ts
}

func (ts trustedKeySet) empty() bool {
	return len(ts.fingerprints) == 0 && len(ts.normPubKeys) == 0
}

func (ts trustedKeySet) isTrusted(k authKeyRecord) bool {
	if fp := strings.TrimSpace(k.fingerprint); fp != "" && ts.fingerprints[fp] {
		return true
	}
	if pub := strings.TrimSpace(k.publicKey); pub != "" {
		norm := NormalizePublicKey(pub)
		if norm != "" && ts.normPubKeys[norm] {
			return true
		}
		if parsed, err := ParseSSHPublicKey(pub); err == nil {
			if parsed.Fingerprint != "" && ts.fingerprints[parsed.Fingerprint] {
				return true
			}
			if parsed.NormalizedKey != "" && ts.normPubKeys[parsed.NormalizedKey] {
				return true
			}
		}
	}
	return false
}

type hostIdentityIndex struct {
	targetIDs []string
	users     map[string]map[string]*userRecord // targetID -> username -> *userRecord
	authKeys  map[string][]authKeyRecord        // targetID -> keys
	orphanMap map[string]map[string][]authKeyRecord
	// unverified holds keys that could not be judged because no trust baseline exists (targetID -> keys).
	unverified map[string][]authKeyRecord
	hosts      map[string]*remediation.Host
}

// unknownKeys returns the fingerprints of the keys on a host that nobody registered.
func (idx hostIdentityIndex) unknownKeys(targetID string) []string {
	var out []string
	for _, keys := range idx.orphanMap[targetID] {
		for _, k := range keys {
			if k.fingerprint != "" {
				out = append(out, k.fingerprint)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// unneeded returns the accounts of a host that a fix may disable: they are not expired yet, no other rule here
// reports them, kyuu does not log in with them, and another administrator can log in.
func (idx hostIdentityIndex) unneeded(eval core.EvalContext, targetID string) []*userRecord {
	h := idx.hosts[targetID]
	if h == nil {
		return nil
	}
	var out []*userRecord
	for _, name := range sortedUsernames(idx.users[targetID]) {
		u, a := idx.users[targetID][name], h.Account(name)
		if a == nil || a.Expired || u.uid == 0 || name == "root" || u.nopasswd || len(idx.orphanMap[targetID][name]) > 0 ||
			isRestrictedCollectorAccount(*u, eval.Config) {
			continue
		}
		if eval.Config != nil && slices.ContainsFunc(eval.Config.Targets, func(t core.TargetConfig) bool { return t.ID == targetID && t.SSHUser == name }) {
			continue
		}
		// Who gets in is only known with the settings of sshd.
		if a.Admin && h.SSHD != nil && len(h.AdminsBesides(name)) == 0 {
			continue
		}
		out = append(out, u)
	}
	return out
}

// takesPassword reports whether somebody who knows or guesses a password gets a shell with the account.
func (idx hostIdentityIndex) takesPassword(u *userRecord) bool {
	return u.interactiveShell && !idx.hosts[u.targetID].Account(u.username).Locked()
}

// onlyKeyOpens reports whether the account is known to have no password, on a host where sshd takes none.
func (idx hostIdentityIndex) onlyKeyOpens(u *userRecord) bool {
	h := idx.hosts[u.targetID]
	if h == nil || h.SSHD == nil || !h.SSHD.KeysOnly {
		return false
	}
	a := h.Account(u.username)
	return a != nil && a.Locked()
}

func buildHostIdentityIndex(eval core.EvalContext) hostIdentityIndex {
	idx := hostIdentityIndex{
		users:      make(map[string]map[string]*userRecord),
		authKeys:   make(map[string][]authKeyRecord),
		orphanMap:  make(map[string]map[string][]authKeyRecord),
		unverified: make(map[string][]authKeyRecord),
		hosts:      remediation.Hosts(eval.Facts),
	}
	targetSet := make(map[string]bool)
	hostHistoryDays := make(map[string]int)

	for _, f := range eval.FactsOfKind("host.meta") {
		if f.TargetID == "" {
			continue
		}
		targetSet[f.TargetID] = true
		if hd, ok := intVal(f.Data, "login_history_days"); ok && hd > 0 {
			hostHistoryDays[f.TargetID] = hd
		}
	}

	ensureUser := func(targetID, username string) *userRecord {
		targetSet[targetID] = true
		if idx.users[targetID] == nil {
			idx.users[targetID] = make(map[string]*userRecord)
		}
		u, exists := idx.users[targetID][username]
		if !exists {
			u = &userRecord{
				targetID: targetID,
				username: username,
				uid:      -1,
			}
			idx.users[targetID][username] = u
		}
		return u
	}

	for _, f := range eval.FactsOfKind("host.user") {
		username := strings.TrimSpace(strVal(f.Data, "username"))
		if f.TargetID == "" || username == "" {
			continue
		}
		u := ensureUser(f.TargetID, username)
		if uid, ok := intVal(f.Data, "uid"); ok {
			u.uid = uid
			u.hasUID = true
		}
		if gid, ok := intVal(f.Data, "gid"); ok {
			u.gid = gid
		}
		u.home = strVal(f.Data, "home")
		u.shell = strVal(f.Data, "shell")
		u.groups = strSliceVal(f.Data, "groups")
		if inter, ok := boolVal(f.Data, "interactive_shell"); ok {
			u.interactiveShell = inter
		} else {
			u.interactiveShell = isInteractiveShell(u.shell)
		}
		if fc, ok := boolVal(f.Data, "forced_command_only"); ok {
			u.forcedCommandOnly = fc
		}
		u.nopasswd, _ = boolVal(f.Data, "nopasswd")
		u.sudoAll, _ = boolVal(f.Data, "sudo_all")
		u.sudoersFile = strVal(f.Data, "sudoers_file")
		u.lastLoginAt = strings.TrimSpace(strVal(f.Data, "last_login_at"))
		if inact, ok := intVal(f.Data, "inactive_days"); ok && inact >= 0 {
			val := inact
			u.inactiveDays = &val
		} else if u.lastLoginAt != "" && !strings.EqualFold(u.lastLoginAt, "never") && !eval.Now.IsZero() {
			if parsedTime, err := time.Parse(time.RFC3339, u.lastLoginAt); err == nil && !eval.Now.Before(parsedTime) {
				days := int(eval.Now.Sub(parsedTime).Hours() / 24)
				u.inactiveDays = &days
			}
		}
		if hd, ok := intVal(f.Data, "history_days"); ok && hd > 0 {
			val := hd
			u.historyDays = &val
		}
	}

	// Attach accumulated history_days from EvalContext.LoginHistoryDays or host.meta when missing on user fact.
	for targetID, userMap := range idx.users {
		for username, u := range userMap {
			if u.historyDays != nil {
				continue
			}
			if eval.LoginHistoryDays != nil {
				if hd, ok := eval.LoginHistoryDays[targetID+":"+username]; ok && hd > 0 {
					val := hd
					u.historyDays = &val
					continue
				}
				if hd, ok := eval.LoginHistoryDays[targetID]; ok && hd > 0 {
					val := hd
					u.historyDays = &val
					continue
				}
			}
			if hd, ok := hostHistoryDays[targetID]; ok && hd > 0 {
				val := hd
				u.historyDays = &val
			}
		}
	}

	// Collect authorized_keys and compute orphan status against trustedKeySet.
	// Without any trusted key there is no baseline: every key would look orphaned, so none is judged.
	trusted := buildTrustedKeySet(eval)
	hasBaseline := !trusted.empty()
	paired := pairedKeysOf(eval)
	seenKeys := make(map[string]bool)
	for _, f := range eval.FactsOfKind("host.authorized_key") {
		username := strings.TrimSpace(strVal(f.Data, "username"))
		if f.TargetID == "" || username == "" {
			continue
		}
		u := ensureUser(f.TargetID, username)
		rec := authKeyRecord{
			targetID:      f.TargetID,
			username:      username,
			path:          strVal(f.Data, "path"),
			keyType:       strVal(f.Data, "key_type"),
			publicKey:     strVal(f.Data, "public_key"),
			fingerprint:   strVal(f.Data, "fingerprint"),
			comment:       strVal(f.Data, "comment"),
			forcedCommand: strVal(f.Data, "forced_command"),
			expiryTime:    strVal(f.Data, "expiry_time"),
		}
		if rec.publicKey != "" && (rec.fingerprint == "" || rec.keyType == "" || rec.comment == "") {
			if parsed, err := ParseSSHPublicKey(rec.publicKey); err == nil {
				if rec.keyType == "" {
					rec.keyType = parsed.KeyType
				}
				if rec.fingerprint == "" {
					rec.fingerprint = parsed.Fingerprint
				}
				if rec.comment == "" {
					rec.comment = parsed.Comment
				}
				if rec.forcedCommand == "" {
					rec.forcedCommand = parsed.ForcedCommand
				}
			}
		}
		if rec.path == "" {
			if u.home != "" {
				rec.path = strings.TrimRight(u.home, "/") + "/.ssh/authorized_keys"
			} else if username == "root" {
				rec.path = "/root/.ssh/authorized_keys"
			} else {
				rec.path = fmt.Sprintf("/home/%s/.ssh/authorized_keys", username)
			}
		}

		dedupKey := f.TargetID + "|" + username + "|" + rec.fingerprint + "|" + NormalizePublicKey(rec.publicKey)
		if seenKeys[dedupKey] {
			continue
		}
		if rec.opensNothing(evalNow(eval)) {
			continue
		}
		seenKeys[dedupKey] = true

		idx.authKeys[f.TargetID] = append(idx.authKeys[f.TargetID], rec)

		if used, _ := boolVal(f.Data, "used_by_kyuu"); used || isRestrictedCollectorKey(rec, *u, eval.Config) || paired.has(rec, *u) {
			continue
		}
		if !hasBaseline {
			idx.unverified[f.TargetID] = append(idx.unverified[f.TargetID], rec)
			continue
		}
		if trusted.isTrusted(rec) {
			continue
		}
		if idx.orphanMap[f.TargetID] == nil {
			idx.orphanMap[f.TargetID] = make(map[string][]authKeyRecord)
		}
		idx.orphanMap[f.TargetID][username] = append(idx.orphanMap[f.TargetID][username], rec)
	}

	for t := range targetSet {
		idx.targetIDs = append(idx.targetIDs, t)
		if h := idx.hosts[t]; h != nil {
			h.UnknownKeys = idx.unknownKeys(t)
		}
	}
	sort.Strings(idx.targetIDs)
	return idx
}

func evaluateOrphanSSHKeys(eval core.EvalContext, wantPrivileged bool) ([]core.Finding, error) {
	idx := buildHostIdentityIndex(eval)
	now := evalNow(eval)
	var findings []core.Finding

	for _, targetID := range idx.targetIDs {
		orphansByUser := idx.orphanMap[targetID]
		if len(orphansByUser) == 0 {
			continue
		}
		usernames := make([]string, 0, len(orphansByUser))
		for u := range orphansByUser {
			usernames = append(usernames, u)
		}
		sort.Strings(usernames)

		sshExp := resolveHostSSHExposure(eval, targetID)

		for _, username := range usernames {
			keys := orphansByUser[username]
			if len(keys) == 0 {
				continue
			}
			u := idx.users[targetID][username]
			if u == nil {
				u = &userRecord{targetID: targetID, username: username, uid: -1}
			}
			priv := isPrivilegedAccount(*u)
			if priv != wantPrivileged {
				continue
			}

			primary := keys[0]
			reach := sshExp.reachability
			if !sshExp.present {
				reach = core.Reachability{
					Level:   core.ReachLocalOnly,
					Sources: []string{"authorized_keys"},
				}
			}

			ruleID := RuleOrphanSSHKey
			severity := core.RiskMedium
			impact := core.ImpactServiceCompromise
			if priv {
				ruleID = RuleOrphanSSHKeyPrivileged
				severity = core.RiskHigh
				impact = core.ImpactRootOrEscape
			}

			attackPath := BuildPivotAttackPath(PivotPathInput{
				HostID:          targetID,
				SSHBindAddress:  sshExp.bindAddress,
				SSHPort:         sshExp.port,
				SSHReachability: reach.Level,
				KeyComment:      primary.comment,
				KeyFingerprint:  primary.fingerprint,
				Username:        username,
				UID:             u.uid,
				InactiveDays:    u.inactiveDays,
				HistoryDays:     u.historyDays,
				LastLoginAt:     u.lastLoginAt,
				Groups:          u.groups,
				NopasswdSudo:    u.nopasswd,
			})

			fps := make([]string, 0, len(keys))
			for _, k := range keys {
				if k.fingerprint != "" {
					fps = append(fps, k.fingerprint)
				}
			}

			ev := map[string]any{
				"username":             username,
				"authorized_keys_path": primary.path,
				"key_type":             primary.keyType,
				"key_fingerprint":      primary.fingerprint,
				"comment":              primary.comment,
				"orphan_key_count":     len(keys),
				"groups":               u.groups,
				"privileged_groups":    privilegedGroupsOf(u.groups),
				"ssh_port":             sshExp.port,
				"ssh_port_public":      reach.IsPublic(),
			}
			if len(fps) > 1 {
				ev["all_key_fingerprints"] = fps
			}
			ev["unknown_fingerprints"] = idx.unknownKeys(targetID)
			if u.inactiveDays != nil {
				ev["inactive_days"] = *u.inactiveDays
			}
			var historyPtr *int
			if u.historyDays != nil && *u.historyDays < 90 && u.inactiveDays == nil {
				hd := *u.historyDays
				historyPtr = &hd
				ev["history_days"] = hd
				ev["history_label"] = FormatLoginHistoryLabel(u.lastLoginAt, u.inactiveDays, u.historyDays)
			}

			assetID := fmt.Sprintf("%s:user:%s", targetID, username)
			f := core.Finding{
				RuleID:   ruleID,
				Module:   ModuleID,
				Title:    fmt.Sprintf("Orphan SSH key · %s", username),
				Severity: severity,
				Impact:   impact,
				Asset: core.Asset{
					Type:     "user",
					ID:       assetID,
					Name:     username,
					Host:     targetID,
					Location: primary.path,
					Scope:    core.AssetScopeHost,
				},
				Reachability: reach,
				AttackPath:   attackPath,
				HistoryDays:  historyPtr,
				Status:       core.StatusNew,
				FirstSeenAt:  now,
				LastSeenAt:   now,
			}
			f.SetEvidence(ev)
			f.EnsureFingerprint(primary.fingerprint)
			attachSingleRemediation(&f)
			findings = append(findings, f)
		}
	}

	return findings, nil
}

// evaluateNoTrustBaseline reports, once per host, SSH keys that cannot be judged because no trusted key is configured.
func evaluateNoTrustBaseline(eval core.EvalContext) ([]core.Finding, error) {
	idx := buildHostIdentityIndex(eval)
	now := evalNow(eval)
	var findings []core.Finding
	for _, targetID := range idx.targetIDs {
		keys := idx.unverified[targetID]
		if len(keys) == 0 {
			continue
		}
		users := map[string]bool{}
		fps := make([]string, 0, len(keys))
		var register []remediation.HostKey
		for _, k := range keys {
			users[k.username] = true
			if k.fingerprint != "" {
				fps = append(fps, k.fingerprint)
			}
			register = append(register, remediation.HostKey{Fingerprint: k.fingerprint, Comment: k.comment})
		}
		usernames := slices.Sorted(maps.Keys(users))
		sort.Strings(fps)

		f := core.Finding{
			RuleID:   RuleNoTrustBaseline,
			Module:   ModuleID,
			Title:    fmt.Sprintf("No SSH trust baseline · %d keys unverified", len(keys)),
			Severity: core.RiskLow,
			Impact:   core.ImpactLow,
			Asset: core.Asset{
				Type:  "host",
				ID:    targetID,
				Name:  targetID,
				Host:  targetID,
				Scope: core.AssetScopeHost,
			},
			Reachability: core.Reachability{Level: core.ReachLocalOnly, Sources: []string{"authorized_keys"}},
			Status:       core.StatusNew,
			FirstSeenAt:  now,
			LastSeenAt:   now,
			Remediation:  remediation.RegisterSSHKeys(register),
		}
		f.SetEvidence(map[string]any{
			"unverified_key_count":    len(keys),
			"users":                   usernames,
			"unverified_fingerprints": fps,
			"trust_baseline":          false,
		})
		f.EnsureFingerprint(targetID)
		findings = append(findings, f)
	}
	return findings, nil
}

// cloudSudoers holds the files in which cloud-init and the guest agent of Google Cloud let the users that they create
// run sudo without a password. These have none.
var cloudSudoers = []string{"/etc/sudoers.d/90-cloud-init-users", "/etc/sudoers.d/google_sudoers"}

func evaluateNopasswdSudo(eval core.EvalContext) ([]core.Finding, error) {
	idx := buildHostIdentityIndex(eval)
	now := evalNow(eval)
	var findings []core.Finding

	for _, targetID := range idx.targetIDs {
		userMap := idx.users[targetID]
		usernames := sortedUsernames(userMap)
		for _, username := range usernames {
			u := userMap[username]
			if !u.nopasswd {
				continue
			}
			if u.uid == 0 || username == "root" {
				continue
			}
			if isRestrictedCollectorAccount(*u, eval.Config) {
				continue
			}

			sudoFile := u.sudoersFile
			if sudoFile == "" {
				sudoFile = "/etc/sudoers"
			}
			legacy := isLegacyAccountName(username)
			unused := legacy || !u.interactiveShell || u.inactiveDays != nil && *u.inactiveDays >= StaleAccountWarningDays
			if !unused && idx.onlyKeyOpens(u) && username != core.DefaultEnforceSSHUser { // KYUU gives this one a single command
				continue // there is no password that sudo could ask for
			}
			severity := core.RiskMedium
			switch {
			case slices.Contains(cloudSudoers, sudoFile):
				severity = core.RiskLow
			case unused:
				severity = core.RiskHigh
			}

			ev := map[string]any{
				"username":     username,
				"nopasswd":     true,
				"sudoers_file": sudoFile,
				"legacy_name":  legacy,
			}
			if len(u.groups) > 0 {
				ev["groups"] = u.groups
			}
			if u.inactiveDays != nil {
				ev["inactive_days"] = *u.inactiveDays
			}
			var historyPtr *int
			if u.historyDays != nil && *u.historyDays < 90 && u.inactiveDays == nil {
				hd := *u.historyDays
				historyPtr = &hd
				ev["history_days"] = hd
				ev["history_label"] = FormatLoginHistoryLabel(u.lastLoginAt, u.inactiveDays, u.historyDays)
			}

			assetID := fmt.Sprintf("%s:user:%s", targetID, username)
			f := core.Finding{
				RuleID:   RuleNopasswdSudoLegacyAccount,
				Module:   ModuleID,
				Title:    fmt.Sprintf("Passwordless sudo account · %s", username),
				Severity: severity,
				Impact:   core.ImpactRootOrEscape,
				Asset: core.Asset{
					Type:     "user",
					ID:       assetID,
					Name:     username,
					Host:     targetID,
					Location: sudoFile,
					Scope:    core.AssetScopeHost,
				},
				Reachability: core.Reachability{
					Level:   core.ReachLocalOnly,
					Sources: []string{"sudoers"},
				},
				HistoryDays: historyPtr,
				Status:      core.StatusNew,
				FirstSeenAt: now,
				LastSeenAt:  now,
			}
			f.SetEvidence(ev)
			f.EnsureFingerprint(sudoFile + ":NOPASSWD")
			attachSingleRemediation(&f)
			findings = append(findings, f)
		}
	}

	return findings, nil
}

func evaluateLegacyAccounts(eval core.EvalContext) ([]core.Finding, error) {
	idx := buildHostIdentityIndex(eval)
	now := evalNow(eval)
	var findings []core.Finding

	for _, targetID := range idx.targetIDs {
		sshExp := resolveHostSSHExposure(eval, targetID)

		for _, u := range idx.unneeded(eval, targetID) {
			username := u.username
			// The keys of an account have rules of their own.
			if !isLegacyAccountName(username) || !idx.takesPassword(u) {
				continue
			}

			reach := resolveAccountLoginReachability(sshExp, userHasAuthorizedKey(idx.authKeys[targetID], username))

			ev := map[string]any{
				"username":          username,
				"shell":             u.shell,
				"interactive_shell": u.interactiveShell,
				"groups":            u.groups,
			}
			if u.inactiveDays != nil {
				ev["inactive_days"] = *u.inactiveDays
			}

			var historyPtr *int
			if u.historyDays != nil && (*u.historyDays < 90 || u.inactiveDays == nil) {
				hd := *u.historyDays
				historyPtr = &hd
				ev["history_days"] = hd
				if u.inactiveDays == nil {
					ev["last_login"] = "unknown"
					ev["history_label"] = FormatLoginHistoryLabel(u.lastLoginAt, u.inactiveDays, u.historyDays)
				}
			}

			location := u.home
			if location == "" {
				location = "/etc/passwd"
			}
			assetID := fmt.Sprintf("%s:user:%s", targetID, username)
			f := core.Finding{
				RuleID:   RuleLegacyAccountNaming,
				Module:   ModuleID,
				Title:    fmt.Sprintf("Legacy account · %s", username),
				Severity: core.RiskMedium,
				Impact:   core.ImpactLow,
				Asset: core.Asset{
					Type:     "user",
					ID:       assetID,
					Name:     username,
					Host:     targetID,
					Location: location,
					Scope:    core.AssetScopeHost,
				},
				Reachability: reach,
				HistoryDays:  historyPtr,
				Status:       core.StatusNew,
				FirstSeenAt:  now,
				LastSeenAt:   now,
			}
			f.SetEvidence(ev)
			f.EnsureFingerprint(username)
			attachSingleRemediation(&f)
			findings = append(findings, f)
		}
	}

	return findings, nil
}

func evaluateStaleAccounts(eval core.EvalContext) ([]core.Finding, error) {
	idx := buildHostIdentityIndex(eval)
	now := evalNow(eval)
	var findings []core.Finding

	for _, targetID := range idx.targetIDs {
		sshExp := resolveHostSSHExposure(eval, targetID)

		for _, u := range idx.unneeded(eval, targetID) {
			username := u.username
			hasKey := userHasAuthorizedKey(idx.authKeys[targetID], username)
			if u.inactiveDays == nil || *u.inactiveDays < StaleAccountWarningDays || !hasKey && !idx.takesPassword(u) {
				continue
			}
			if isLegacyAccountName(username) && idx.takesPassword(u) {
				continue // reported for its name
			}

			days := *u.inactiveDays
			priv := isPrivilegedAccount(*u)
			severity := core.RiskLow
			impact := core.ImpactLow
			if days >= StaleAccountHighDays || priv {
				severity = core.RiskMedium
				impact = core.ImpactServiceCompromise
			}
			if days >= StaleAccountHighDays && priv {
				severity = core.RiskHigh
				impact = core.ImpactRootOrEscape
			}

			reach := resolveAccountLoginReachability(sshExp, hasKey)
			ev := map[string]any{
				"username":          username,
				"inactive_days":     days,
				"last_login_at":     u.lastLoginAt,
				"shell":             u.shell,
				"interactive_shell": u.interactiveShell,
				"has_ssh_key":       hasKey,
				"groups":            u.groups,
			}
			var historyPtr *int
			if u.historyDays != nil {
				hd := *u.historyDays
				historyPtr = &hd
				ev["history_days"] = hd
			}

			location := u.home
			if location == "" {
				location = "/etc/passwd"
			}
			assetID := fmt.Sprintf("%s:user:%s", targetID, username)
			f := core.Finding{
				RuleID:   RuleStaleAccount,
				Module:   ModuleID,
				Title:    fmt.Sprintf("Stale account · %s", username),
				Severity: severity,
				Impact:   impact,
				Asset: core.Asset{
					Type:     "user",
					ID:       assetID,
					Name:     username,
					Host:     targetID,
					Location: location,
					Scope:    core.AssetScopeHost,
				},
				Reachability: reach,
				HistoryDays:  historyPtr,
				Status:       core.StatusNew,
				FirstSeenAt:  now,
				LastSeenAt:   now,
			}
			f.SetEvidence(ev)
			f.EnsureFingerprint(fmt.Sprintf("%s:stale", username))
			attachSingleRemediation(&f)
			findings = append(findings, f)
		}
	}

	return findings, nil
}

func resolveAccountLoginReachability(sshExp sshExposure, hasSSHKey bool) core.Reachability {
	if !sshExp.present {
		return core.Reachability{
			Level:   core.ReachLocalOnly,
			Sources: []string{"passwd"},
		}
	}
	if hasSSHKey {
		return sshExp.reachability
	}
	if sshExp.reachability.Level == core.ReachLocalOnly {
		return sshExp.reachability
	}
	return core.Reachability{
		Level:   core.ReachInternalOnly,
		Sources: []string{"ssh_login_plane"},
	}
}

func resolveHostSSHExposure(eval core.EvalContext, targetID string) sshExposure {
	tunnels := eval.TargetFacts(targetID, "host.tunnel")
	extPorts := externalOpenPortsForTarget(eval, targetID)
	extEnabled := isExternalViewEnabled(eval.Config)

	best := sshExposure{port: 22}
	for _, f := range eval.TargetFacts(targetID, "host.socket") {
		port, _ := intVal(f.Data, "port")
		svc := strings.ToLower(strVal(f.Data, "service"))
		proc := strings.ToLower(strVal(f.Data, "process"))
		if port != 22 && svc != "ssh" && proc != "sshd" {
			continue
		}
		if port <= 0 {
			port = 22
		}
		bindAddr := core.SocketAddress(f.Data)
		if bindAddr == "" {
			bindAddr = "0.0.0.0"
		}
		iface := strings.TrimSpace(strVal(f.Data, "interface"))
		tunnel := strings.TrimSpace(strVal(f.Data, "tunnel"))
		fwAllowed, hasFW := boolVal(f.Data, "firewall_allowed")
		extVer, _ := boolVal(f.Data, "external_verified")
		if extPorts[port] {
			extVer = true
		}

		reach := classifySocketReachability(bindAddr, iface, tunnel, port, hasFW, fwAllowed, extEnabled && extVer, tunnels)
		cand := sshExposure{
			present:      true,
			bindAddress:  bindAddr,
			port:         port,
			reachability: reach,
		}
		if !best.present || cand.reachability.Level.RankWeight() > best.reachability.Level.RankWeight() ||
			(cand.reachability.Level.RankWeight() == best.reachability.Level.RankWeight() && isPreferredIPv4Bind(cand.bindAddress, best.bindAddress)) {
			best = cand
		}
	}
	return best
}

func isPreferredIPv4Bind(cand, current string) bool {
	return !strings.Contains(cand, ":") && strings.Contains(current, ":")
}

func isExternalViewEnabled(cfg *core.Config) bool {
	if cfg == nil {
		return true
	}
	return cfg.ExternalView.ShodanEnabled() || cfg.ExternalView.ExternalProbeEnabled()
}

func externalOpenPortsForTarget(eval core.EvalContext, targetID string) map[int]bool {
	res := make(map[int]bool)
	for _, f := range eval.TargetFacts(targetID, "external.exposure") {
		switch raw := f.Data["open_ports"].(type) {
		case []int:
			for _, p := range raw {
				res[p] = true
			}
		case []any:
			for _, item := range raw {
				if p, ok := anyToInt(item); ok {
					res[p] = true
				}
			}
		}
	}
	return res
}

func classifySocketReachability(
	bindAddr, iface, tunnel string,
	port int,
	hasFW, fwAllowed, externallyVerified bool,
	tunnels []core.Fact,
) core.Reachability {
	addr := strings.Trim(bindAddr, "[]")
	lowerTunnel := strings.ToLower(tunnel)
	lowerIface := strings.ToLower(iface)

	// 1. Loopback (including Cloudflare Tunnel pointing to 127.0.0.1:port).
	if isLoopbackAddr(addr) || lowerIface == "lo" {
		sources := []string{"socket"}
		if lowerTunnel != "" || matchesCloudflareTunnelUpstream(port, tunnels) {
			sources = append(sources, "cloudflare_tunnel")
		}
		return core.Reachability{
			Level:   core.ReachLocalOnly,
			Sources: sources,
		}
	}

	// 2. Private Zero Trust mesh / VPN tunnel (Tailscale, WireGuard, Cloudflare Tunnel).
	if isTunnelIsolated(addr, lowerIface, lowerTunnel, port, tunnels) {
		return core.Reachability{
			Level:   core.ReachInternalOnly,
			Sources: []string{"socket", "tunnel"},
		}
	}

	// 3. Private RFC1918 / ULA LAN address.
	if isPrivateIP(addr) {
		return core.Reachability{
			Level:   core.ReachInternalOnly,
			Sources: []string{"socket"},
		}
	}

	// 4. Host inbound firewall explicitly blocking public access.
	if hasFW && !fwAllowed && !externallyVerified {
		return core.Reachability{
			Level:   core.ReachLocalOnly,
			Sources: []string{"socket", "firewall"},
		}
	}

	// 5. Publicly exposed (verified vs inferred).
	if externallyVerified {
		return core.Reachability{
			Level:    core.ReachPublicVerified,
			Verified: true,
			Sources:  []string{"socket", "firewall", "external_view"},
		}
	}
	return core.Reachability{
		Level:    core.ReachPublicInferred,
		Verified: false,
		Sources:  []string{"socket", "firewall"},
	}
}

func isLoopbackAddr(addr string) bool {
	if addr == "localhost" || addr == "127.0.0.1" || addr == "::1" {
		return true
	}
	ip := net.ParseIP(addr)
	return ip != nil && ip.IsLoopback()
}

func isTailscaleCGNAT(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	// 100.64.0.0/10
	return ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127
}

func isPrivateIP(addr string) bool {
	ip := net.ParseIP(addr)
	if ip == nil {
		return false
	}
	return ip.IsPrivate() || ip.IsLinkLocalUnicast() || isTailscaleCGNAT(ip)
}

func isTunnelIsolated(addr, lowerIface, lowerTunnel string, port int, tunnels []core.Fact) bool {
	switch lowerTunnel {
	case "tailscale", "headscale", "wireguard", "cloudflare_tunnel", "cloudflared":
		return true
	}
	if strings.HasPrefix(lowerIface, "tailscale") || strings.HasPrefix(lowerIface, "wg") {
		return true
	}
	if ip := net.ParseIP(addr); ip != nil && isTailscaleCGNAT(ip) {
		return true
	}
	for _, tf := range tunnels {
		active, hasActive := boolVal(tf.Data, "active")
		if hasActive && !active {
			continue
		}
		if tIface := strings.ToLower(strVal(tf.Data, "interface")); tIface != "" && tIface == lowerIface {
			return true
		}
		for _, cidr := range strSliceVal(tf.Data, "addresses") {
			hostPart := strings.Split(cidr, "/")[0]
			if hostPart != "" && hostPart == addr {
				return true
			}
		}
	}
	return matchesCloudflareTunnelUpstream(port, tunnels) && isLoopbackAddr(addr)
}

func matchesCloudflareTunnelUpstream(port int, tunnels []core.Fact) bool {
	portSuffix := fmt.Sprintf(":%d", port)
	for _, tf := range tunnels {
		kind := strings.ToLower(strVal(tf.Data, "kind"))
		proc := strings.ToLower(strVal(tf.Data, "process"))
		if kind != "cloudflare_tunnel" && proc != "cloudflared" {
			continue
		}
		active, hasActive := boolVal(tf.Data, "active")
		if hasActive && !active {
			continue
		}
		upstream := strVal(tf.Data, "upstream")
		if strings.HasSuffix(upstream, portSuffix) || strings.Contains(upstream, portSuffix+"/") {
			return true
		}
	}
	return false
}

func isPrivilegedAccount(u userRecord) bool {
	if u.uid == 0 || u.username == "root" || u.nopasswd || u.sudoAll {
		return true
	}
	return containsAnyGroup(u.groups, "docker", "sudo", "wheel", "admin", "administrators")
}

func privilegedGroupsOf(groups []string) []string {
	var out []string
	for _, g := range groups {
		switch strings.ToLower(strings.TrimSpace(g)) {
		case "docker", "sudo", "wheel", "admin", "root", "administrators":
			out = append(out, strings.TrimSpace(g))
		}
	}
	return out
}

func isRestrictedCollectorAccount(u userRecord, cfg *core.Config) bool {
	if u.username == "kyuu-ro" {
		return true
	}
	if u.forcedCommandOnly && !u.interactiveShell {
		return true
	}
	if cfg != nil {
		for _, t := range cfg.Targets {
			if t.SSHUser != "" && t.SSHUser == u.username && u.forcedCommandOnly {
				return true
			}
		}
	}
	return false
}

func isRestrictedCollectorKey(k authKeyRecord, u userRecord, cfg *core.Config) bool {
	if isRestrictedCollectorAccount(u, cfg) || k.username == "kyuu-ro" {
		return true
	}
	return strings.Contains(k.forcedCommand, "kyuu-readonly-collect")
}

func isInteractiveShell(shell string) bool {
	s := strings.ToLower(strings.TrimSpace(shell))
	if s == "" {
		return false
	}
	switch {
	case strings.HasSuffix(s, "/nologin"),
		strings.HasSuffix(s, "/false"),
		s == "/dev/null",
		strings.HasSuffix(s, "/sync"),
		strings.HasSuffix(s, "/halt"),
		strings.HasSuffix(s, "/shutdown"):
		return false
	default:
		return true
	}
}

// oldName matches a part of an account name that tells a test or a former job: "test", "tmp", "backupuser".
var oldName = regexp.MustCompile(`^(test|temp|tmp|dev|backup|staging)(user|usr|admin|account|acct|acc|er|ing|s)?$`)

// isLegacyAccountName reports whether one of the words in an account name is such a part.
func isLegacyAccountName(username string) bool {
	words := strings.FieldsFunc(strings.ToLower(username), func(r rune) bool { return r < 'a' || r > 'z' })
	return slices.ContainsFunc(words, oldName.MatchString)
}

func userHasAuthorizedKey(keys []authKeyRecord, username string) bool {
	for _, k := range keys {
		if k.username == username {
			return true
		}
	}
	return false
}

func sortedUsernames(m map[string]*userRecord) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func evalNow(eval core.EvalContext) time.Time {
	if !eval.Now.IsZero() {
		return eval.Now.UTC()
	}
	return time.Now().UTC()
}

func attachSingleRemediation(f *core.Finding) {
	if f == nil {
		return
	}
	s := []core.Finding{*f}
	remediation.AttachRemediations(nil, s, nil)
	*f = s[0]
}

func strVal(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	switch v := m[key].(type) {
	case string:
		return v
	case fmt.Stringer:
		return v.String()
	default:
		return ""
	}
}

func intVal(m map[string]any, key string) (int, bool) {
	if m == nil {
		return 0, false
	}
	return anyToInt(m[key])
}

func anyToInt(raw any) (int, bool) {
	switch v := raw.(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case int32:
		return int(v), true
	case float64:
		return int(v), true
	case float32:
		return int(v), true
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return n, true
		}
		return 0, false
	default:
		return 0, false
	}
}

func boolVal(m map[string]any, key string) (bool, bool) {
	if m == nil {
		return false, false
	}
	switch v := m[key].(type) {
	case bool:
		return v, true
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true", "yes", "1":
			return true, true
		case "false", "no", "0":
			return false, true
		}
	}
	return false, false
}

func strSliceVal(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	switch v := m[key].(type) {
	case []string:
		out := make([]string, len(v))
		copy(out, v)
		return out
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}
