package cloud

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// serverOf names the server of GitHub or GitLab that a finding is about.
func serverOf(f core.Finding) string {
	return cmp.Or(strVal(f.Evidence, "server"), map[string]string{"github": "github.com", "gitlab": "gitlab.com"}[strVal(f.Evidence, "provider")])
}

// ownServer returns the name of a server that a team runs itself, or nothing for the public ones.
func ownServer(apiBaseURL string) string {
	u, err := url.Parse(apiBaseURL)
	if err != nil || u.Host == "api.github.com" || u.Host == "gitlab.com" {
		return ""
	}
	return u.Host
}

func githubCLI(f core.Finding) string { return onServer("gh api", f) }
func gitlabCLI(f core.Finding) string { return onServer("glab api", f) }

func onServer(command string, f core.Finding) string {
	if server := strVal(f.Evidence, "server"); server != "" {
		command += " --hostname " + remediation.Quote(server)
	}
	return command
}

// evaluateReadWriteDeployKeys reports keys of servers that can change the code of a repository. Somebody has to break
// into the server first, so this alone lets nobody in.
func evaluateReadWriteDeployKeys(eval core.EvalContext) ([]core.Finding, error) {
	var findings []core.Finding
	seen := map[string]bool{}
	for _, key := range eval.FactsOfKind(FactKindOrgDeployKey) {
		writes, _ := boolVal(key.Data, "read_write")
		reads, known := boolVal(key.Data, "read_only")
		provider, repo, id := strings.ToLower(strVal(key.Data, "provider")), strVal(key.Data, "repo"), strVal(key.Data, "key_id")
		asset := fmt.Sprintf("%s:repo:%s:deploy_key:%s", provider, repo, id)
		if !writes && (!known || reads) || repo == "" || id == "" || seen[asset] {
			continue
		}
		seen[asset] = true
		title := strVal(key.Data, "title")
		f := core.Finding{
			RuleID: RuleOrgDeployKeyReadWrite, Module: ModuleCloudIdentity, Severity: core.RiskMedium, Impact: core.ImpactServiceCompromise,
			Title:       "Read-write deploy key · " + clipRunes(repo, 44),
			Explanation: fmt.Sprintf("Whoever has the deploy key %s can change the code of %s.", cmp.Or(title, id), repo),
			Asset: core.Asset{
				Type: "deploy_key", ID: asset, Name: cmp.Or(title, id), Host: key.TargetID, Location: repo, Scope: core.AssetScopeRepo,
			},
			Reachability: core.Reachability{Level: core.ReachPublicInferred, Sources: []string{FactKindOrgDeployKey}},
			Remediation:  core.RemediationPlan{TemplateID: TemplateOrgRestrictDeployKey},
			Status:       core.StatusNew, FirstSeenAt: evalNow(eval), LastSeenAt: evalNow(eval),
		}
		ev := map[string]any{
			"provider": provider, "org": strVal(key.Data, "org"), "repo": repo, "key_id": id, "title": title,
			"key_fingerprint": strVal(key.Data, "fingerprint"), "read_only": false, "read_write": true,
		}
		for _, name := range []string{"public_key", "last_used_at", "server"} {
			if v := strVal(key.Data, name); v != "" {
				ev[name] = v
			}
		}
		f.SetEvidence(ev)
		f.EnsureFingerprint(provider + "|" + repo + "|" + id)
		findings = append(findings, f)
	}
	sortFindingsDeterministically(findings)
	return findings, nil
}

// writeReadOnlyKey takes the right to change the code from a deploy key. Its server goes on with the key it has.
func writeReadOnlyKey(f core.Finding) core.RemediationPlan {
	provider, repo, id := strVal(f.Evidence, "provider"), strVal(f.Evidence, "repo"), strVal(f.Evidence, "key_id")
	plan := core.RemediationPlan{Variant: provider}
	if day, _, _ := strings.Cut(strVal(f.Evidence, "last_used_at"), "T"); day != "" {
		plan.Before = append(plan.Before, remediation.Note("deploy_key_used", "date", day))
	}
	plan.Before = append(plan.Before, remediation.Note("deploy_key_pushes", "name", f.Asset.Name))
	line := strVal(f.Evidence, "public_key")
	switch {
	case provider == "gitlab":
		set := fmt.Sprintf("%s --method PUT projects/%s/deploy_keys/%s -F can_push=", gitlabCLI(f), url.PathEscape(repo), id)
		plan.Before = append(plan.Before, providerOf(f).where(serverOf(f)+"/"+repo+" → Settings → Repository → Deploy keys"))
		plan.Commands, plan.Undo = []string{set + "false"}, []string{set + "true"}
	case provider == "github" && line != "":
		plan.Before = append(plan.Before, providerOf(f).where(serverOf(f)+"/"+repo+"/settings/keys"))
		plan.Commands, plan.Undo = []string{replaceGitHubKey(f, line, true)}, []string{replaceGitHubKey(f, line, false)}
	}
	return plan
}

// replaceGitHubKey returns the command that gives a deploy key other rights. GitHub cannot change a key, so the command
// deletes it and adds the same one again. When it stopped after the first half, it adds the key the next time.
func replaceGitHubKey(f core.Finding, line string, readOnly bool) string {
	keys := "repos/" + strVal(f.Evidence, "repo") + "/keys"
	quoted, _ := json.Marshal(line)
	return remediation.Chain(
		fmt.Sprintf(`id="$(%s --paginate %s --jq %s)"`, githubCLI(f), keys, remediation.Quote(".[] | select(.key == "+string(quoted)+") | .id")),
		fmt.Sprintf(`if [ -n "$id" ]; then %s --method DELETE "%s/$id"; fi`, githubCLI(f), keys),
		fmt.Sprintf("%s --method POST %s -f title=%s -f key=%s -F read_only=%t --silent", githubCLI(f), keys, remediation.Quote(strVal(f.Evidence, "title")), remediation.Quote(line), readOnly),
	)
}
