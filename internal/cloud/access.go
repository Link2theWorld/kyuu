package cloud

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// unusedKeyDays is how long nothing has used a key before the plan switches it off: more than a month, so that a job
// that runs once a month counts as use. AWS Security Hub takes the same number.
const unusedKeyDays = 45

// keyFinding returns the finding for a key that programs use to sign in to a cloud account, with what the plan needs.
func keyFinding(eval core.EvalContext, key core.Fact) core.Finding {
	provider, account, user := strVal(key.Data, "provider"), strVal(key.Data, "account_id"), strVal(key.Data, "username")
	id := MaskAccessKeyID(strVal(key.Data, "key_id"))
	fingerprint := cmp.Or(strVal(key.Data, "key_fingerprint"), KeyIDFingerprint(provider+":"+account+":"+user+":"+id))
	privileged, _ := boolVal(key.Data, "privileged")
	f := core.Finding{
		Module: ModuleCloudIdentity, Severity: core.RiskMedium, Impact: core.ImpactDataExposure,
		Asset: core.Asset{
			Type: "cloud_iam_key", ID: fmt.Sprintf("%s:%s:iam_key:%s:%s", provider, account, user, id), Name: user, Host: key.TargetID,
			Location: fmt.Sprintf("%s/%s/%s", provider, account, id), Scope: core.AssetScopeHost,
		},
		Reachability: core.Reachability{Level: core.ReachPublicInferred, Sources: []string{"cloud_iam"}},
		Status:       core.StatusNew, FirstSeenAt: evalNow(eval), LastSeenAt: evalNow(eval),
	}
	if privileged {
		f.Severity, f.Impact = core.RiskHigh, core.ImpactRootOrEscape
	}
	ev := map[string]any{
		"provider": provider, "account_id": account, "username": user, "key_id": id, "key_fingerprint": fingerprint, "active": true,
		"privileged": privileged, "used_in": keyFiles(eval, fingerprint),
	}
	for _, name := range []string{"age_days", "last_used_at", "last_used_service", "never_used", "vault_names"} {
		if v, ok := key.Data[name]; ok {
			ev[name] = v
		}
	}
	if days, ok := intVal(key.Data, "last_used_days"); ok && days >= 0 {
		ev["last_used_days"] = days
	}
	f.SetEvidence(ev)
	return f
}

// keyFiles returns the files of audited servers and repositories that hold a key.
func keyFiles(eval core.EvalContext, fingerprint string) []string {
	var files []string
	for _, kind := range []string{"secret.credential_file", "secret.app_file"} {
		for _, f := range eval.FactsOfKind(kind) {
			for _, e := range decode[[]struct{ Fingerprint string }](f.Data["entries"]) {
				// The collector keeps the start of the same hash.
				if start, ok := strings.CutPrefix(e.Fingerprint, "sha256:"); ok && start != "" && strings.HasPrefix(fingerprint, start) {
					files = mergeUniqueStrings(files, []string{f.TargetID + ":" + strVal(f.Data, "path")})
				}
			}
		}
	}
	for _, f := range eval.FactsOfKind("secret.metadata") {
		if strVal(f.Data, "value_sha256") == fingerprint {
			files = mergeUniqueStrings(files, []string{f.TargetID + ":" + strVal(f.Data, "location")})
		}
	}
	return files
}

// evaluateStaleIAMAccessKeys reports keys that are older than three months. Their age alone lets nobody in, so AWS
// Security Hub calls them medium as well.
func evaluateStaleIAMAccessKeys(eval core.EvalContext) ([]core.Finding, error) {
	var findings []core.Finding
	seen := map[string]bool{}
	for _, key := range eval.FactsOfKind(FactKindCloudIAMAccessKey) {
		active, _ := boolVal(key.Data, "active")
		age, _ := intVal(key.Data, "age_days")
		if !active || age <= StaleIAMKeyDays {
			continue
		}
		f := keyFinding(eval, key)
		if seen[f.Asset.ID] {
			continue
		}
		seen[f.Asset.ID] = true
		provider := strings.ToUpper(strVal(f.Evidence, "provider"))
		f.RuleID = RuleCloudIAMStaleAccessKey
		f.Title = fmt.Sprintf("Unrotated %s IAM key (%d d) · %s", provider, age, f.Asset.Name)
		if len(f.Title) > 72 {
			f.Title = fmt.Sprintf("Unrotated %s IAM key (%d d)", provider, age)
		}
		f.Explanation = fmt.Sprintf("%s key %s of %s in account %s is %d days old.",
			provider, strVal(f.Evidence, "key_id"), f.Asset.Name, strVal(f.Evidence, "account_id"), age)
		f.Remediation = core.RemediationPlan{TemplateID: TemplateCloudRotateIAMKey}
		f.Evidence["zt_law"] = string(core.LawZT01)
		f.EnsureFingerprint(strVal(f.Evidence, "key_fingerprint"))
		findings = append(findings, f)
	}
	sortFindingsDeterministically(findings)
	return findings, nil
}

// keyCommands returns what switches a key off and on again, the page that lists the keys of its account, and the one that
// shows whether something uses it. The audit keeps the two ends of an ID, so the commands look it up by the last one. When
// that finds no key or two, the provider refuses the ID.
func keyCommands(f core.Finding) (off, on, keys, usage string) {
	_, end, _ := strings.Cut(strVal(f.Evidence, "key_id"), "...")
	user := strVal(f.Evidence, "username")
	account := remediation.Quote(user)
	switch strVal(f.Evidence, "provider") {
	case "aws":
		command := fmt.Sprintf(`aws iam update-access-key --user-name %[1]s --access-key-id "$(aws iam list-access-keys --user-name %[1]s --query "AccessKeyMetadata[?ends_with(AccessKeyId, '%[2]s')].AccessKeyId" --output text)" --status `, account, end)
		keys = "IAM → Users → " + user + " → Security credentials"
		return command + "Inactive", command + "Active", keys, keys
	case "gcp":
		where := fmt.Sprintf("--iam-account=%s --project=%s", account, remediation.Quote(strVal(f.Evidence, "account_id")))
		id := fmt.Sprintf(`"$(gcloud iam service-accounts keys list %s --managed-by=user --filter='name~%s$' --format='value(name.basename())')" %s`, where, end, where)
		page := "IAM & Admin → Service Accounts → " + user
		return "gcloud iam service-accounts keys disable " + id, "gcloud iam service-accounts keys enable " + id, page + " → Keys", page + " → Metrics"
	}
	return "", "", "", ""
}

// keyUse says when something last used a key, and where the audit found it.
func keyUse(f core.Finding) []core.PlanNote {
	var notes []core.PlanNote
	if never, _ := boolVal(f.Evidence, "never_used"); never {
		notes = append(notes, remediation.Note("cloud_key_never_used"))
	} else if at := strVal(f.Evidence, "last_used_at"); at != "" {
		day, _, _ := strings.Cut(at, "T")
		notes = append(notes, remediation.Note("cloud_key_last_used", "date", day, "service", cmp.Or(strVal(f.Evidence, "last_used_service"), "?")))
	}
	if files := strSliceVal(f.Evidence, "used_in"); len(files) > 0 {
		notes = append(notes, remediation.Note("cloud_key_in_files", "files", strings.Join(files, ", ")))
	}
	return notes
}

// writeRetireKey switches a key off when nothing uses it. Otherwise the notes say what comes first.
func writeRetireKey(f core.Finding) core.RemediationPlan {
	plan := core.RemediationPlan{Variant: strVal(f.Evidence, "provider")}
	off, on, keys, usage := keyCommands(f)
	if names := strSliceVal(f.Evidence, "vault_names"); len(names) > 0 {
		store := make([]string, len(names))
		for i, name := range names {
			store[i] = "kyuu vault set " + remediation.Quote(name)
		}
		plan.Before = []core.PlanNote{remediation.Note("cloud_key_of_kyuu", "page", keys, "command", strings.Join(store, " && "))}
		return plan
	}
	plan.Before = keyUse(f)
	never, _ := boolVal(f.Evidence, "never_used")
	days, known := intVal(f.Evidence, "last_used_days")
	switch {
	case never || known && days >= unusedKeyDays:
		plan.Before = append(plan.Before, providerOf(f).where(keys))
		plan.Commands, plan.Undo = []string{off}, []string{on}
		return plan
	case known:
		plan.Before = append(plan.Before, remediation.Note("cloud_key_replace", "page", keys, "command", off))
	default:
		plan.Before = append(plan.Before, remediation.Note("cloud_key_look", "page", usage, "command", off))
	}
	plan.Before = append(plan.Before, remediation.Note("cloud_key_on_again", "command", on))
	return plan
}

// writeRevokeOffboarded takes the access to a cloud account from somebody who has left. A key is switched off even when
// something uses it, as that may be the person.
func writeRevokeOffboarded(f core.Finding) core.RemediationPlan {
	plan := core.RemediationPlan{Variant: strVal(f.Evidence, "provider")}
	if strVal(f.Evidence, "key_id") == "" {
		user := strVal(f.Evidence, "username")
		page := "IAM → Users → " + user + " → Security credentials"
		plan.Variant += " login"
		plan.Before = []core.PlanNote{remediation.Note("cloud_login_deleted", "page", page), providerOf(f).where(page)}
		plan.Commands = []string{"aws iam delete-login-profile --user-name " + remediation.Quote(user)}
		return plan
	}
	if len(strSliceVal(f.Evidence, "vault_names")) > 0 {
		return writeRetireKey(f)
	}
	off, on, keys, _ := keyCommands(f)
	plan.Before = append(keyUse(f), remediation.Note("cloud_key_stops", "page", keys), providerOf(f).where(keys))
	plan.Commands, plan.Undo = []string{off}, []string{on}
	return plan
}
