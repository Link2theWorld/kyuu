package secrets

import (
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
)

const (
	// RuleSecretInGit is a .env or Compose file with secrets that a git repository tracks.
	RuleSecretInGit = "secrets.in_git"
	// RuleSecretOnWebsite is a .env or Compose file that a website hands out.
	RuleSecretOnWebsite = "secrets.on_website"
	// RuleDefaultPassword is a container with a password that images, guides and sample files use.
	RuleDefaultPassword = "secrets.default_password"
)

// appFile is a .env or Compose file of an application. A secret in it is the normal way to run software: the rules
// report who else gets to read it.
type appFile struct {
	targetID, path, class string
	// data is the fact of the collector that read the running system, if one did.
	data map[string]any
	keys []credEntryRec
	// shared is set when every account of the host may read the file, opened when its content is known.
	shared, opened bool
	// repository is set for a file under the repository paths of the settings, repo when an index tracks the file.
	repository bool
	repo       string
	ageDays    int
}

func appFiles(eval core.EvalContext) []*appFile {
	byPath := map[string]*appFile{}
	var out []*appFile
	for _, f := range eval.FactsOfKind(credfile.FactKindAppFile) {
		p, class := strVal(f.Data, "path"), strVal(f.Data, "file_class")
		if f.TargetID == "" || p == "" || class == "" {
			continue
		}
		repository, _ := boolVal(f.Data, "in_repository")
		key := fmt.Sprintf("%s\x00%v\x00%s", f.TargetID, repository, p)
		a := byPath[key]
		if a == nil {
			a = &appFile{targetID: f.TargetID, path: p, class: class, repository: repository, data: f.Data}
			byPath[key] = a
			out = append(out, a)
		}
		if strVal(f.Data, "group_name") != "" {
			a.data = f.Data
		}
		shared, _ := boolVal(f.Data, "world_accessible")
		opened, _ := boolVal(f.Data, "opened")
		a.shared, a.opened = a.shared || shared, a.opened || opened
		a.repo = firstNonEmpty(a.repo, strVal(f.Data, "repo_path"))
		a.ageDays = max(a.ageDays, intOr(f.Data, "estimated_age_days", 0))
		for _, m := range mapSlice(f.Data["entries"]) {
			name := strVal(m, "key_name")
			e := credEntryRec{
				// "services.db.environment.POSTGRES_PASSWORD" in a Compose file that the host was asked about.
				keyName: name[strings.LastIndexByte(name, '.')+1:], line: intOr(m, "line", 0), secretKind: strVal(m, "secret_kind"),
			}
			if openName(e.keyName, e.secretKind) || isNoKey(e.keyName, strVal(m, "fingerprint")) {
				continue
			}
			if strVal(m, "status") == credfile.StatusInline && !slices.ContainsFunc(a.keys, func(k credEntryRec) bool { return k.line == e.line }) {
				a.keys = append(a.keys, e)
			}
		}
	}
	for _, a := range out {
		slices.SortFunc(a.keys, func(x, y credEntryRec) int { return x.line - y.line })
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].targetID != out[j].targetID {
			return out[i].targetID < out[j].targetID
		}
		return out[i].path < out[j].path
	})
	return out
}

// severity is high for keys that open more than this application.
func (a *appFile) severity() core.RiskLevel {
	for _, k := range a.keys {
		switch k.secretKind {
		case KindAWSAccessKey, KindAWSSecretKey, KindPEMPrivateKey, KindStripeAPIKey, KindGitHubToken:
			return core.RiskHigh
		}
	}
	return core.RiskMedium
}

func (a *appFile) finding(eval core.EvalContext, rule, title string, severity core.RiskLevel, reach core.Reachability) core.Finding {
	var names, itemNames, kinds []string
	var lines []int
	for _, k := range a.keys {
		if !slices.Contains(names, k.keyName) {
			names = append(names, k.keyName)
		}
		lines = append(lines, k.line)
		itemNames = append(itemNames, k.keyName)
		kinds = append(kinds, k.secretKind)
	}
	ev := map[string]any{
		"zt_law": string(core.LawZT01), "path": a.path, "location": a.path, "file_class": a.class,
		"keys": names, "lines": lines, "item_names": itemNames, "item_kinds": kinds, "estimated_age_days": a.ageDays,
	}
	if len(a.keys) > 0 {
		ev["key_name"], ev["line"], ev["secret_kind"] = names[0], lines[0], kinds[0]
	}
	if eval.TargetPlatform(a.targetID) == core.PlatformWindows {
		ev["platform"] = core.PlatformWindows
	}
	asset := core.Asset{
		Type: "file", ID: a.targetID + ":file:" + a.path, Name: path.Base(a.path), Host: a.targetID, Location: a.path, Scope: core.AssetScopeHost,
	}
	if a.class == credfile.ClassComposeFile {
		asset.Scope, asset.ID = core.AssetScopeRepo, a.targetID+":repo:"+a.path
		if len(lines) > 0 {
			asset.Location += fmt.Sprintf(":%d", lines[0])
		}
	}
	at := evalNow(eval)
	f := core.Finding{
		RuleID: rule, Module: ModuleID, Title: title + " · " + asset.Name, Severity: severity, Impact: core.ImpactDataExposure,
		Asset: asset, Reachability: reach, Status: core.StatusNew, FirstSeenAt: at, LastSeenAt: at,
	}
	f.SetEvidence(ev)
	return f
}

// add puts facts into the evidence of a finding.
func (a *appFile) add(f *core.Finding, keys ...string) {
	ev := map[string]any{}
	for k, v := range f.Evidence {
		ev[k] = v
	}
	for _, k := range keys {
		if v, ok := a.data[k]; ok {
			ev[k] = v
		}
	}
	f.SetEvidence(ev)
}

func (a *appFile) done(f core.Finding) core.Finding {
	f.EnsureFingerprint(a.path)
	attachSingleRemediation(&f)
	return f
}

// evaluateSharedFiles reports the files of one class that every account of the host may read.
func evaluateSharedFiles(eval core.EvalContext, class string) []core.Finding {
	var out []core.Finding
	for _, a := range appFiles(eval) {
		if a.class != class || a.repository || !a.shared || len(a.keys) == 0 {
			continue
		}
		rule, severity, source := RuleStaticEnvToken, a.severity(), "env_file"
		if class == credfile.ClassComposeFile {
			rule, severity, source = RulePlaintextComposeCredential, core.RiskHigh, "compose_config"
		}
		f := a.finding(eval, rule, "Secrets every account can read", severity, core.Reachability{Level: core.ReachLocalOnly, Sources: []string{source}})
		a.add(&f, "mode", "path_is_fixed", "group_name", "group_readable", "used_by", "shared_group_name", "no_user_found", "platform_path", "platform_mode", "platform_used_by")
		f.Evidence["owner_uid"] = a.data["uid"]
		out = append(out, a.done(f))
	}
	return out
}

// evaluateSecretsInGit reports the files that a repository tracks. Whoever has the repository has them.
func evaluateSecretsInGit(eval core.EvalContext) []core.Finding {
	var out []core.Finding
	files := appFiles(eval)
	for _, a := range files {
		// A Compose file under the paths of the settings belongs to a repository, also without its index.
		tracked := a.repo != "" || a.repository && a.class == credfile.ClassComposeFile
		if !tracked || len(a.keys) == 0 {
			continue
		}
		// The values here can be others than those in the repository, until somebody commits the file.
		severity := core.RiskHigh
		if differs, _ := boolVal(a.data, "repo_differs"); differs {
			severity = core.RiskMedium
		}
		f := a.finding(eval, RuleSecretInGit, "File with secrets in a git repository", severity, core.Reachability{Level: core.ReachLocalOnly, Sources: []string{"git_index"}})
		a.add(&f, "repo_path", "repo_differs", "in_repository", "env_file_used", "env_used_by", "env_shared_group_name", "env_link_path", "platform_path")
		if slices.ContainsFunc(files, func(b *appFile) bool {
			return b.repo != "" && b.targetID == a.targetID && b.path == path.Join(path.Dir(a.path), ".env")
		}) {
			f.Evidence["env_file_in_git"] = true
		}
		out = append(out, a.done(f))
	}
	return out
}

// evaluateSecretsOnWebsites reports the files that a website hands out.
func evaluateSecretsOnWebsites(eval core.EvalContext) []core.Finding {
	var out []core.Finding
	for _, a := range appFiles(eval) {
		sites := mapSlice(a.data["websites"])
		// What a file holds that nobody else may read is not known.
		if len(sites) == 0 || a.opened && len(a.keys) == 0 {
			continue
		}
		reach := core.Reachability{Level: core.ReachLocalOnly, Sources: []string{"web_server_config"}, Detail: strVal(sites[0], "url")}
		severity := core.RiskHigh
		for _, s := range sites {
			if public, _ := boolVal(s, "public"); public {
				reach.Level, reach.Detail, severity = core.ReachPublicInferred, strVal(s, "url"), core.RiskCritical
			}
		}
		f := a.finding(eval, RuleSecretOnWebsite, "File with secrets on a website", severity, reach)
		a.add(&f, "websites")
		out = append(out, a.done(f))
	}
	return out
}

// evaluateDefaultPasswords reports the running containers that got a password everybody knows.
func evaluateDefaultPasswords(eval core.EvalContext) []core.Finding {
	var out []core.Finding
	for _, c := range eval.FactsOfKind("container.runtime") {
		names := strSlice(c.Data, "known_value_names")
		if len(names) == 0 {
			continue
		}
		name := strVal(c.Data, "name")
		at := evalNow(eval)
		severity, reach := core.RiskMedium, core.Reachability{Level: core.ReachLocalOnly, Sources: []string{"container_config"}}
		if slices.ContainsFunc(strSlice(c.Data, "ports"), func(p string) bool { return !strings.HasPrefix(p, "127.") && !strings.HasPrefix(p, "::1") }) {
			severity = core.RiskHigh
		}
		ev := map[string]any{"zt_law": string(core.LawZT01), "keys": names, "key_name": names[0], "secret_kind": KindDatabasePassword}
		for _, k := range []string{"name", "image", "engine", "compose_project", "compose_service", "compose_files", "settings", "ports"} {
			if v, ok := c.Data[k]; ok {
				ev[k] = v
			}
		}
		f := core.Finding{
			RuleID: RuleDefaultPassword, Module: ModuleID, Title: "Default password · " + name, Severity: severity, Impact: core.ImpactDataExposure,
			Asset: core.Asset{
				Type: "container", ID: c.TargetID + ":container:" + name, Name: name, Host: c.TargetID, Location: name, Scope: core.AssetScopeHost,
			},
			Reachability: reach, Status: core.StatusNew, FirstSeenAt: at, LastSeenAt: at,
		}
		f.SetEvidence(ev)
		f.EnsureFingerprint(name + ":" + strings.Join(names, ","))
		attachSingleRemediation(&f)
		out = append(out, f)
	}
	return out
}
