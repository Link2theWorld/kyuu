package cloud

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/identity"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

const (
	// Org & Enterprise IdP Rule IDs.
	RuleOrgAdmin2FADisabled      = "org.admin_2fa_disabled"
	RuleOrgMember2FADisabled     = "org.member_2fa_disabled"
	RuleOrgOutsideCollaborator   = "org.outside_collaborator_access"
	RuleOrgDeployKeyReadWrite    = "org.deploy_key_read_write"
	RuleIdPPrivilegedMFADisabled = "idp.privileged_mfa_disabled"
	RuleOffboardedUserActiveCred = "identity.offboarded_user_active_credential"

	// Deterministic Remediation Template IDs for Org, IdP, and Cross-Source Correlation findings.
	TemplateOrgEnforce2FA         = "ORG-01/enforce-org-2fa"
	TemplateOrgReviewCollaborator = "ORG-02/review-outside-collaborator"
	TemplateOrgRestrictDeployKey  = "ORG-03/replace-rw-deploy-key"
	TemplateIdPEnforceMFA         = "IDP-01/enforce-privileged-mfa"
	TemplateCrossRevokeOffboarded = "IDP-02/revoke-offboarded-credentials"
)

// CrossAuditRules returns all v0.2/v0.3 GitHub/GitLab Org, Enterprise IdP, and Cross-Source Correlation rules.
func CrossAuditRules() []core.Rule {
	return []core.Rule{
		core.RuleFunc{
			RuleID:     RuleOrgAdmin2FADisabled,
			ModuleName: ModuleCloudIdentity,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateOrgMembers(eval, true)
			},
		},
		core.RuleFunc{
			RuleID:     RuleOrgMember2FADisabled,
			ModuleName: ModuleCloudIdentity,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateOrgMembers(eval, false)
			},
		},
		core.RuleFunc{
			RuleID:     RuleOrgOutsideCollaborator,
			ModuleName: ModuleCloudIdentity,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateOutsideCollaborators(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleOrgDeployKeyReadWrite,
			ModuleName: ModuleCloudIdentity,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateReadWriteDeployKeys(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleIdPPrivilegedMFADisabled,
			ModuleName: ModuleCloudIdentity,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateIdPPrivilegedMFA(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleOffboardedUserActiveCred,
			ModuleName: ModuleCloudIdentity,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateOffboardedActiveCredentials(eval)
			},
		},
	}
}

func crossAuditTemplates() []core.RemediationTemplate {
	return []core.RemediationTemplate{
		remediation.Elsewhere{Name: TemplateOrgEnforce2FA, On: providerName, Write: writeSecondFactor},
		remediation.Elsewhere{Name: TemplateOrgReviewCollaborator, On: providerName, Write: writeOutsider},
		remediation.Elsewhere{Name: TemplateOrgRestrictDeployKey, On: providerName, Write: writeReadOnlyKey},
		remediation.Elsewhere{Name: TemplateIdPEnforceMFA, On: providerName, Write: writeSecondFactor},
		remediation.Elsewhere{Name: TemplateCrossRevokeOffboarded, On: providerName, Write: writeRevokeOffboarded},
	}
}

// ============================================================================
// Cross-Source Offboarded Identity Correlation (IdP/Org x Host SSH x Cloud IAM)
// ============================================================================

type offboardedIdentity struct {
	provider        string
	status          string
	primaryLabel    string
	emails          map[string]bool
	handles         map[string]bool
	sshFingerprints map[string]bool
}

func collectOffboardedIdentities(eval core.EvalContext) []*offboardedIdentity {
	byCanonical := make(map[string]*offboardedIdentity)
	var order []string

	registerHandleVariants := func(id *offboardedIdentity, raw string) {
		t := strings.ToLower(strings.TrimSpace(raw))
		if t == "" {
			return
		}
		if strings.Contains(t, "@") {
			id.emails[t] = true
			local := emailLocalPart(t)
			if !isGenericSystemUsername(local) {
				id.handles[local] = true
				id.handles[strings.ReplaceAll(local, ".", "_")] = true
				id.handles[strings.ReplaceAll(local, ".", "-")] = true
				id.handles[strings.ReplaceAll(local, "-", "_")] = true
			}
			return
		}
		if !isGenericSystemUsername(t) {
			id.handles[t] = true
			id.handles[strings.ReplaceAll(t, ".", "_")] = true
			id.handles[strings.ReplaceAll(t, "-", "_")] = true
		}
	}

	ensureEntry := func(canonicalKey, provider, status, label string) *offboardedIdentity {
		ent, exists := byCanonical[canonicalKey]
		if !exists {
			ent = &offboardedIdentity{
				provider:        provider,
				status:          status,
				primaryLabel:    label,
				emails:          make(map[string]bool),
				handles:         make(map[string]bool),
				sshFingerprints: make(map[string]bool),
			}
			byCanonical[canonicalKey] = ent
			order = append(order, canonicalKey)
		}
		return ent
	}

	for _, f := range eval.FactsOfKind(FactKindIdPUser) {
		status := strings.ToLower(strings.TrimSpace(strVal(f.Data, "status")))
		offboarded, _ := boolVal(f.Data, "offboarded")
		if !offboarded && status != "suspended" && status != "deprovisioned" && status != "archived" && status != "disabled" && status != "offboarded" {
			continue
		}
		if status == "" {
			status = "offboarded"
		}
		provider := strings.ToLower(strings.TrimSpace(strVal(f.Data, "provider")))
		email := strings.ToLower(strings.TrimSpace(strVal(f.Data, "email")))
		username := strings.ToLower(strings.TrimSpace(strVal(f.Data, "username")))
		label := email
		if label == "" {
			label = username
		}
		if label == "" {
			continue
		}
		key := email
		if key == "" {
			key = provider + ":" + username
		}
		ent := ensureEntry(key, provider, status, label)
		registerHandleVariants(ent, email)
		registerHandleVariants(ent, username)
		for _, al := range strSliceVal(f.Data, "aliases") {
			registerHandleVariants(ent, al)
		}
		for _, fp := range strSliceVal(f.Data, "ssh_fingerprints") {
			if tfp := strings.TrimSpace(fp); tfp != "" {
				ent.sshFingerprints[tfp] = true
			}
		}
	}

	for _, f := range eval.FactsOfKind(FactKindOrgMember) {
		offboarded, _ := boolVal(f.Data, "offboarded")
		suspended, _ := boolVal(f.Data, "suspended")
		active, hasActive := boolVal(f.Data, "active")
		if !offboarded && !suspended && (!hasActive || active) {
			continue
		}
		provider := strings.ToLower(strings.TrimSpace(strVal(f.Data, "provider")))
		org := strings.TrimSpace(strVal(f.Data, "org"))
		username := strings.ToLower(strings.TrimSpace(strVal(f.Data, "username")))
		email := strings.ToLower(strings.TrimSpace(strVal(f.Data, "email")))
		label := email
		if label == "" {
			label = username
		}
		if label == "" {
			continue
		}
		key := email
		if key == "" {
			key = provider + ":" + org + ":" + username
		}
		ent := ensureEntry(key, provider+"_org", "suspended", label)
		registerHandleVariants(ent, email)
		registerHandleVariants(ent, username)
	}

	// Enrich SSH public key fingerprints from org.member_ssh_key facts matching offboarded handles/emails.
	for _, kf := range eval.FactsOfKind(FactKindOrgMemberSSHKey) {
		kUser := strings.ToLower(strings.TrimSpace(strVal(kf.Data, "username")))
		kEmail := strings.ToLower(strings.TrimSpace(strVal(kf.Data, "email")))
		fp := strings.TrimSpace(strVal(kf.Data, "fingerprint"))
		if fp == "" {
			if pub := strings.TrimSpace(strVal(kf.Data, "public_key")); pub != "" {
				if parsed, err := identity.ParseSSHPublicKey(pub); err == nil {
					fp = parsed.Fingerprint
				}
			}
		}
		if fp == "" {
			continue
		}
		for _, k := range order {
			ent := byCanonical[k]
			if (kEmail != "" && ent.emails[kEmail]) || (kUser != "" && ent.handles[kUser]) {
				ent.sshFingerprints[fp] = true
			}
		}
	}

	sort.Strings(order)
	out := make([]*offboardedIdentity, 0, len(order))
	for _, k := range order {
		out = append(out, byCanonical[k])
	}
	return out
}

// isGenericSystemUsername reports a name that stands for a task and not for a person. The mailbox info@ that is closed and
// the account info of a server have nothing to do with each other.
func isGenericSystemUsername(u string) bool {
	switch strings.ToLower(strings.TrimSpace(u)) {
	case "", "root", "admin", "ubuntu", "debian", "ec2-user", "centos", "alpine", "nobody", "daemon", "www-data", "postgres", "redis", "git", "deploy", "kyuu-ro",
		"administrator", "azureuser", "opc", "fedora", "rocky", "almalinux", "vagrant", "pi", "user", "guest", "mysql", "mongodb", "nginx", "docker",
		"ansible", "jenkins", "gitlab", "gitlab-runner", "github-runner", "runner", "ci", "app", "api", "web", "www", "bot", "service", "svc",
		"test", "demo", "dev", "devops", "ops", "it", "team", "office", "mail", "info", "contact", "hello", "support", "help", "sales", "billing",
		"marketing", "finance", "accounting", "hr", "jobs", "legal", "privacy", "security", "monitoring", "alerts", "abuse", "webmaster",
		"postmaster", "hostmaster", "noreply", "no-reply", "newsletter":
		return true
	default:
		return false
	}
}

// namesAddress reports whether a comment has an email address in it, and not a longer one that ends or begins like it.
func namesAddress(comment, email string) bool {
	word := func(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' }
	for from := 0; ; {
		i := strings.Index(comment[from:], email)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(email)
		longer := start > 0 && (word(comment[start-1]) || strings.IndexByte("._%+-", comment[start-1]) >= 0) ||
			end < len(comment) && word(comment[end]) || end+1 < len(comment) && comment[end] == '.' && word(comment[end+1])
		if !longer {
			return true
		}
		from = start + 1
	}
}

func (id *offboardedIdentity) matchesPrincipal(username, email string) bool {
	lEmail := strings.ToLower(strings.TrimSpace(email))
	if lEmail != "" && id.emails[lEmail] {
		return true
	}
	if lEmail != "" && id.handles[emailLocalPart(lEmail)] {
		return true
	}
	lUser := strings.ToLower(strings.TrimSpace(username))
	if lUser == "" {
		return false
	}
	if strings.Contains(lUser, "@") {
		if id.emails[lUser] || id.handles[emailLocalPart(lUser)] {
			return true
		}
	}
	return id.handles[lUser]
}

func (id *offboardedIdentity) matchesAuthorizedKey(hostUser, fp, comment string) bool {
	trimmedFP := strings.TrimSpace(fp)
	if trimmedFP != "" && id.sshFingerprints[trimmedFP] {
		return true
	}
	lHostUser := strings.ToLower(strings.TrimSpace(hostUser))
	if lHostUser != "" && !isGenericSystemUsername(lHostUser) && id.handles[lHostUser] {
		return true
	}
	lComment := strings.ToLower(strings.TrimSpace(comment))
	if lComment == "" {
		return false
	}
	for em := range id.emails {
		if namesAddress(lComment, em) {
			return true
		}
	}
	commentLocal := emailLocalPart(lComment)
	if commentLocal != "" && !isGenericSystemUsername(commentLocal) && id.handles[commentLocal] {
		return true
	}
	return false
}

type hostUserPrivilegeSummary struct {
	uid              int
	groups           []string
	nopasswd         bool
	interactiveShell bool
	home             string
}

func indexHostUsersForCrossAudit(eval core.EvalContext) map[string]map[string]hostUserPrivilegeSummary {
	res := make(map[string]map[string]hostUserPrivilegeSummary)
	for _, f := range eval.FactsOfKind("host.user") {
		u := strings.TrimSpace(strVal(f.Data, "username"))
		if f.TargetID == "" || u == "" {
			continue
		}
		if res[f.TargetID] == nil {
			res[f.TargetID] = make(map[string]hostUserPrivilegeSummary)
		}
		uid, _ := intVal(f.Data, "uid")
		np, _ := boolVal(f.Data, "nopasswd")
		inter, hasInter := boolVal(f.Data, "interactive_shell")
		if !hasInter {
			shell := strings.ToLower(strings.TrimSpace(strVal(f.Data, "shell")))
			inter = shell != "" && !strings.Contains(shell, "nologin") && !strings.Contains(shell, "false")
		}
		res[f.TargetID][u] = hostUserPrivilegeSummary{
			uid:              uid,
			groups:           strSliceVal(f.Data, "groups"),
			nopasswd:         np,
			interactiveShell: inter,
			home:             strVal(f.Data, "home"),
		}
	}
	return res
}

func resolveHostSSHPlane(eval core.EvalContext, targetID string) (bindAddr string, port int, reach core.Reachability) {
	port = 22
	bindAddr = "127.0.0.1"
	reach = core.Reachability{Level: core.ReachLocalOnly, Sources: []string{"host"}}

	extOpen := make(map[int]bool)
	for _, ef := range eval.TargetFacts(targetID, "external.exposure") {
		if raw, ok := ef.Data["open_ports"]; ok {
			switch tv := raw.(type) {
			case []int:
				for _, p := range tv {
					extOpen[p] = true
				}
			case []any:
				for _, item := range tv {
					if v, ok := intVal(map[string]any{"p": item}, "p"); ok {
						extOpen[v] = true
					}
				}
			}
		}
	}

	for _, sf := range eval.TargetFacts(targetID, "host.socket") {
		p, ok := intVal(sf.Data, "port")
		proc := strings.ToLower(strVal(sf.Data, "process"))
		svc := strings.ToLower(strVal(sf.Data, "service"))
		if !ok || (p != 22 && proc != "sshd" && svc != "ssh") {
			continue
		}
		b := core.SocketAddress(sf.Data)
		if b == "" {
			b = "0.0.0.0"
		}
		tunnel := strings.ToLower(strings.TrimSpace(strVal(sf.Data, "tunnel")))
		iface := strings.ToLower(strings.TrimSpace(strVal(sf.Data, "interface")))
		fwAllowed, hasFW := boolVal(sf.Data, "firewall_allowed")
		extVer, _ := boolVal(sf.Data, "external_verified")
		if extOpen[p] {
			extVer = true
		}

		cand := core.Reachability{Level: core.ReachPublicInferred, Sources: []string{"socket"}}
		ip := net.ParseIP(strings.Trim(b, "[]"))
		switch {
		case b == "127.0.0.1" || b == "::1" || (ip != nil && ip.IsLoopback()) || iface == "lo":
			cand = core.Reachability{Level: core.ReachLocalOnly, Sources: []string{"socket"}}
		case tunnel != "" || strings.HasPrefix(iface, "tailscale") || strings.HasPrefix(iface, "wg"):
			cand = core.Reachability{Level: core.ReachInternalOnly, Sources: []string{"socket", "tunnel"}}
		case ip != nil && (ip.IsPrivate() || (ip.To4() != nil && ip.To4()[0] == 100 && ip.To4()[1] >= 64 && ip.To4()[1] <= 127)):
			cand = core.Reachability{Level: core.ReachInternalOnly, Sources: []string{"socket"}}
		case hasFW && !fwAllowed && !extVer:
			cand = core.Reachability{Level: core.ReachLocalOnly, Sources: []string{"socket", "firewall"}}
		case extVer:
			cand = core.Reachability{Level: core.ReachPublicVerified, Verified: true, Sources: []string{"socket", "external_view"}}
		}

		if cand.Level.RankWeight() >= reach.Level.RankWeight() {
			port = p
			bindAddr = b
			reach = cand
		}
	}
	return bindAddr, port, reach
}

func evaluateOffboardedActiveCredentials(eval core.EvalContext) ([]core.Finding, error) {
	offboarded := collectOffboardedIdentities(eval)
	if len(offboarded) == 0 {
		return nil, nil
	}

	now := evalNow(eval)
	hostUsers := indexHostUsersForCrossAudit(eval)
	var findings []core.Finding
	seen := make(map[string]bool)

	keysOf := map[*offboardedIdentity][]core.Finding{}
	for _, key := range eval.FactsOfKind(FactKindCloudIAMAccessKey) {
		if active, _ := boolVal(key.Data, "active"); !active {
			continue
		}
		for _, id := range offboarded {
			if id.matchesPrincipal(strVal(key.Data, "username"), strVal(key.Data, "email")) {
				keysOf[id] = append(keysOf[id], keyFinding(eval, key))
			}
		}
	}

	reportedHostUser := make(map[string]bool)

	// 1. Match offboarded identities against host.authorized_key entries.
	for _, ak := range eval.FactsOfKind("host.authorized_key") {
		if ak.TargetID == "" {
			continue
		}
		hostUser := strings.TrimSpace(strVal(ak.Data, "username"))
		pubKey := strings.TrimSpace(strVal(ak.Data, "public_key"))
		fp := strings.TrimSpace(strVal(ak.Data, "fingerprint"))
		comment := strings.TrimSpace(strVal(ak.Data, "comment"))
		akPath := strings.TrimSpace(strVal(ak.Data, "path"))
		if pubKey != "" && (fp == "" || comment == "") {
			if parsed, err := identity.ParseSSHPublicKey(pubKey); err == nil {
				if fp == "" {
					fp = parsed.Fingerprint
				}
				if comment == "" {
					comment = parsed.Comment
				}
			}
		}
		if akPath == "" {
			if hostUser == "root" {
				akPath = "/root/.ssh/authorized_keys"
			} else {
				akPath = fmt.Sprintf("/home/%s/.ssh/authorized_keys", hostUser)
			}
		}

		for _, id := range offboarded {
			if !id.matchesAuthorizedKey(hostUser, fp, comment) {
				continue
			}
			dedup := "ssh|" + ak.TargetID + "|" + hostUser + "|" + fp + "|" + id.primaryLabel
			if seen[dedup] {
				continue
			}
			seen[dedup] = true
			reportedHostUser[ak.TargetID+"|"+hostUser+"|"+id.primaryLabel] = true

			bindAddr, sshPort, sshReach := resolveHostSSHPlane(eval, ak.TargetID)
			uPriv := hostUsers[ak.TargetID][hostUser]
			isRootEquiv := hostUser == "root" || uPriv.uid == 0 || uPriv.nopasswd || hasAnyGroup(uPriv.groups, "docker", "sudo", "wheel", "admin")

			attackPath := []string{
				fmt.Sprintf("offboarded identity %s (%s: %s)", id.primaryLabel, id.provider, id.status),
				fmt.Sprintf("%s SSH %s:%d (%s)", ak.TargetID, bindAddr, sshPort, sshReach.Level),
				fmt.Sprintf("active authorized_keys entry on account %s (%s)", hostUser, firstNonEmpty(comment, fp, "ssh-key")),
			}
			switch {
			case hostUser == "root" || uPriv.uid == 0:
				attackPath = append(attackPath, "uid 0 (direct root)", fmt.Sprintf("root compromise on %s", ak.TargetID))
			case hasAnyGroup(uPriv.groups, "docker"):
				attackPath = append(attackPath, "group docker (root-equivalent)", fmt.Sprintf("root compromise on %s", ak.TargetID))
			case uPriv.nopasswd:
				attackPath = append(attackPath, "sudo NOPASSWD (passwordless root escalation)", fmt.Sprintf("root compromise on %s", ak.TargetID))
			case hasAnyGroup(uPriv.groups, "sudo", "wheel", "admin"):
				attackPath = append(attackPath, "privileged sudoer group", fmt.Sprintf("root compromise on %s", ak.TargetID))
			default:
				attackPath = append(attackPath, fmt.Sprintf("interactive shell access on %s", ak.TargetID))
			}

			if keys := keysOf[id]; len(keys) > 0 {
				ev := keys[0].Evidence
				attackPath = append(attackPath, fmt.Sprintf("cross-cloud pivot: active %s IAM key %s in account %s",
					strings.ToUpper(strVal(ev, "provider")), strVal(ev, "key_id"), strVal(ev, "account_id")))
			}

			severity := core.RiskHigh
			impact := core.ImpactServiceCompromise
			if isRootEquiv {
				impact = core.ImpactRootOrEscape
				if sshReach.IsPublic() {
					severity = core.RiskCritical
				}
			}

			finding := core.Finding{
				RuleID:   RuleOffboardedUserActiveCred,
				Module:   ModuleCloudIdentity,
				Title:    fmt.Sprintf("Offboarded user SSH key active · %s on %s", id.primaryLabel, ak.TargetID),
				Severity: severity,
				Impact:   impact,
				Asset: core.Asset{
					Type:     "user",
					ID:       fmt.Sprintf("%s:user:%s:offboarded:%s", ak.TargetID, hostUser, id.primaryLabel),
					Name:     hostUser,
					Host:     ak.TargetID,
					Location: akPath,
					Scope:    core.AssetScopeHost,
				},
				Reachability: sshReach,
				AttackPath:   attackPath,
				Remediation:  core.RemediationPlan{TemplateID: remediation.TemplateID01RemoveOrphanSSHKey, Params: map[string]string{"username": hostUser}},
				Explanation: fmt.Sprintf("Offboarded %s identity %s (%s) still holds an active SSH key on %s (%s). Attack path: %s.",
					id.provider, id.primaryLabel, id.status, ak.TargetID, akPath, strings.Join(attackPath, " -> ")),
				Status:      core.StatusNew,
				FirstSeenAt: now,
				LastSeenAt:  now,
			}
			finding.SetEvidence(map[string]any{
				"idp_provider":         id.provider,
				"idp_status":           id.status,
				"idp_email":            id.primaryLabel,
				"host_username":        hostUser,
				"authorized_keys_path": akPath,
				"key_fingerprint":      fp,
				"comment":              comment,
				"groups":               uPriv.groups,
				"nopasswd":             uPriv.nopasswd,
			})
			finding.EnsureFingerprint(dedup)
			findings = append(findings, finding)
		}
	}

	// 2. Match offboarded identities against active host.user accounts (interactive shell or NOPASSWD sudo).
	for targetID, uMap := range hostUsers {
		for hostUser, uPriv := range uMap {
			if isGenericSystemUsername(hostUser) || (!uPriv.interactiveShell && !uPriv.nopasswd) {
				continue
			}
			for _, id := range offboarded {
				if !id.matchesPrincipal(hostUser, "") {
					continue
				}
				if reportedHostUser[targetID+"|"+hostUser+"|"+id.primaryLabel] {
					continue
				}
				dedup := "host_user|" + targetID + "|" + hostUser + "|" + id.primaryLabel
				if seen[dedup] {
					continue
				}
				seen[dedup] = true

				bindAddr, sshPort, sshReach := resolveHostSSHPlane(eval, targetID)
				isRootEquiv := uPriv.uid == 0 || uPriv.nopasswd || hasAnyGroup(uPriv.groups, "docker", "sudo", "wheel", "admin")

				attackPath := []string{
					fmt.Sprintf("offboarded identity %s (%s: %s)", id.primaryLabel, id.provider, id.status),
					fmt.Sprintf("%s SSH %s:%d (%s)", targetID, bindAddr, sshPort, sshReach.Level),
					fmt.Sprintf("active Linux account %s on %s", hostUser, targetID),
				}
				if isRootEquiv {
					attackPath = append(attackPath, fmt.Sprintf("privileged escalation -> root compromise on %s", targetID))
				} else {
					attackPath = append(attackPath, fmt.Sprintf("interactive shell access on %s", targetID))
				}

				impact := core.ImpactServiceCompromise
				if isRootEquiv {
					impact = core.ImpactRootOrEscape
				}

				finding := core.Finding{
					RuleID:   RuleOffboardedUserActiveCred,
					Module:   ModuleCloudIdentity,
					Title:    fmt.Sprintf("Offboarded user Linux account active · %s on %s", hostUser, targetID),
					Severity: core.RiskHigh,
					Impact:   impact,
					Asset: core.Asset{
						Type:     "user",
						ID:       fmt.Sprintf("%s:user:%s:offboarded", targetID, hostUser),
						Name:     hostUser,
						Host:     targetID,
						Location: "/etc/passwd",
						Scope:    core.AssetScopeHost,
					},
					Reachability: sshReach,
					AttackPath:   attackPath,
					Remediation:  core.RemediationPlan{TemplateID: remediation.TemplateID03DisableLegacyAccount, Params: map[string]string{"username": hostUser}},
					Explanation: fmt.Sprintf("Offboarded %s identity %s (%s) still has an active Linux account %s on %s. Attack path: %s.",
						id.provider, id.primaryLabel, id.status, hostUser, targetID, strings.Join(attackPath, " -> ")),
					Status:      core.StatusNew,
					FirstSeenAt: now,
					LastSeenAt:  now,
				}
				finding.SetEvidence(map[string]any{
					"idp_provider":  id.provider,
					"idp_status":    id.status,
					"idp_email":     id.primaryLabel,
					"host_username": hostUser,
					"groups":        uPriv.groups,
					"nopasswd":      uPriv.nopasswd,
				})
				finding.EnsureFingerprint(dedup)
				findings = append(findings, finding)
			}
		}
	}

	// 3. Match offboarded identities against active Cloud IAM access keys (AWS / GCP).
	for _, id := range offboarded {
		for _, f := range keysOf[id] {
			provider, account, keyID := strings.ToUpper(strVal(f.Evidence, "provider")), strVal(f.Evidence, "account_id"), strVal(f.Evidence, "key_id")
			dedup := "cloud_key|" + f.Asset.ID + "|" + strVal(f.Evidence, "key_fingerprint") + "|" + id.primaryLabel
			if seen[dedup] {
				continue
			}
			seen[dedup] = true

			blast := fmt.Sprintf("programmatic API access in %s account %s", provider, account)
			f.Severity = core.RiskHigh
			if f.Impact == core.ImpactRootOrEscape {
				blast = fmt.Sprintf("privileged IAM control-plane compromise in %s account %s", provider, account)
				f.Severity = core.RiskCritical
			}
			age, _ := intVal(f.Evidence, "age_days")
			f.RuleID = RuleOffboardedUserActiveCred
			f.Title = fmt.Sprintf("Offboarded user %s IAM key active · %s", provider, f.Asset.Name)
			f.Asset.ID += ":offboarded"
			f.Reachability.Sources = []string{"cloud_iam", "idp"}
			f.AttackPath = []string{
				fmt.Sprintf("offboarded identity %s (%s: %s)", id.primaryLabel, id.provider, id.status),
				fmt.Sprintf("active %s IAM key %s for %s (age %d d)", provider, keyID, f.Asset.Name, age),
				blast,
			}
			f.Remediation = core.RemediationPlan{TemplateID: TemplateCrossRevokeOffboarded}
			f.Explanation = fmt.Sprintf("Offboarded %s identity %s (%s) still holds active %s IAM access key %s (age %d d) in account %s. Attack path: %s.",
				id.provider, id.primaryLabel, id.status, provider, keyID, age, account, strings.Join(f.AttackPath, " -> "))
			f.Evidence["idp_provider"], f.Evidence["idp_status"], f.Evidence["idp_email"] = id.provider, id.status, id.primaryLabel
			f.EnsureFingerprint(dedup)
			findings = append(findings, f)
		}
	}

	// 4. Match offboarded identities against active Cloud IAM console accounts (cloud.iam_user).
	for _, uf := range eval.FactsOfKind(FactKindCloudIAMUser) {
		active, hasActive := boolVal(uf.Data, "active")
		if hasActive && !active {
			continue
		}
		consoleAccess, _ := boolVal(uf.Data, "console_access")
		if !consoleAccess {
			continue
		}
		provider := strings.ToLower(strings.TrimSpace(strVal(uf.Data, "provider")))
		accountID := strings.TrimSpace(strVal(uf.Data, "account_id"))
		u := strings.TrimSpace(strVal(uf.Data, "username"))
		em := strings.TrimSpace(strVal(uf.Data, "email"))
		priv, _ := boolVal(uf.Data, "privileged")

		for _, id := range offboarded {
			if !id.matchesPrincipal(u, em) {
				continue
			}
			dedup := "cloud_user|" + provider + "|" + accountID + "|" + u + "|" + id.primaryLabel
			if seen[dedup] {
				continue
			}
			seen[dedup] = true

			severity := core.RiskHigh
			impact := core.ImpactServiceCompromise
			blast := fmt.Sprintf("interactive console access in %s account %s", strings.ToUpper(provider), accountID)
			if priv {
				severity = core.RiskCritical
				impact = core.ImpactRootOrEscape
				blast = fmt.Sprintf("privileged console administration in %s account %s", strings.ToUpper(provider), accountID)
			}

			attackPath := []string{
				fmt.Sprintf("offboarded identity %s (%s: %s)", id.primaryLabel, id.provider, id.status),
				fmt.Sprintf("active %s console user %s", strings.ToUpper(provider), u),
				blast,
			}

			finding := core.Finding{
				RuleID:   RuleOffboardedUserActiveCred,
				Module:   ModuleCloudIdentity,
				Title:    fmt.Sprintf("Offboarded user %s console login active · %s", strings.ToUpper(provider), u),
				Severity: severity,
				Impact:   impact,
				Asset: core.Asset{
					Type:     "cloud_iam_user",
					ID:       fmt.Sprintf("%s:%s:iam_user:%s:offboarded", provider, accountID, u),
					Name:     u,
					Host:     uf.TargetID,
					Location: fmt.Sprintf("%s/%s/%s", provider, accountID, u),
					Scope:    core.AssetScopeHost,
				},
				Reachability: core.Reachability{
					Level:   core.ReachPublicInferred,
					Sources: []string{"cloud_iam", "idp"},
				},
				AttackPath:  attackPath,
				Remediation: core.RemediationPlan{TemplateID: TemplateCrossRevokeOffboarded},
				Explanation: fmt.Sprintf("Offboarded %s identity %s (%s) retains active %s console access as %s in account %s. Attack path: %s.",
					id.provider, id.primaryLabel, id.status, strings.ToUpper(provider), u, accountID, strings.Join(attackPath, " -> ")),
				Status:      core.StatusNew,
				FirstSeenAt: now,
				LastSeenAt:  now,
			}
			finding.SetEvidence(map[string]any{
				"idp_provider":   id.provider,
				"idp_status":     id.status,
				"idp_email":      id.primaryLabel,
				"provider":       provider,
				"account_id":     accountID,
				"username":       u,
				"console_access": true,
				"privileged":     priv,
			})
			finding.EnsureFingerprint(dedup)
			findings = append(findings, finding)
		}
	}

	sortFindingsDeterministically(findings)
	return findings, nil
}

func hasAnyGroup(groups []string, targets ...string) bool {
	for _, g := range groups {
		for _, t := range targets {
			if strings.EqualFold(strings.TrimSpace(g), t) {
				return true
			}
		}
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
