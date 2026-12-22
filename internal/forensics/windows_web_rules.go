package forensics

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Rules over the win_web_files section of the Windows collector. Windows hosts are read by the audit,
// which has no forensic snapshot, so these rules read facts and are registered for the audit.
const (
	RuleWindowsWebScriptID     = "forensics.windows_web_script"
	RuleWindowsProbeArtifactID = "forensics.windows_probe_artifact"

	factWindowsWebRoot       = "windows.web_root"
	factWindowsProbeArtifact = "windows.probe_artifact"
)

// Accounts that IIS worker processes run as: IUSR, NETWORK SERVICE and application pool identities.
const (
	sidIUSR           = "S-1-5-17"
	sidNetworkService = "S-1-5-20"
	sidAppPoolPrefix  = "S-1-5-82-"
	iisWorkerOwner    = "iis-worker"
)

// RegisterWindowsRules registers the rules over Windows web files.
func RegisterWindowsRules(reg *core.Registry) error {
	if reg == nil {
		return errors.New("forensics: nil registry")
	}
	for _, r := range []core.Rule{NewWindowsWebScriptRule(), NewWindowsProbeArtifactRule()} {
		if err := reg.RegisterRule(r); err != nil {
			return err
		}
	}
	return nil
}

// NewWindowsWebScriptRule scores script files in IIS sites with the signals of
// forensics.webroot_script_suspicious.
func NewWindowsWebScriptRule() core.Rule {
	return core.RuleFunc{RuleID: RuleWindowsWebScriptID, ModuleName: ModuleName, Fn: evalWindowsWebScripts}
}

// NewWindowsProbeArtifactRule flags artex-probe files and the artx5v directory.
func NewWindowsProbeArtifactRule() core.Rule {
	return core.RuleFunc{RuleID: RuleWindowsProbeArtifactID, ModuleName: ModuleName, Fn: evalWindowsProbes}
}

type windowsWebRootFact struct {
	Path  string `json:"path"`
	State string `json:"state"`
	Files []struct {
		Path        string   `json:"path"`
		OwnerSID    string   `json:"owner_sid"`
		Owner       string   `json:"owner"`
		Size        int64    `json:"size_bytes"`
		SHA256      string   `json:"sha256"`
		ModifiedAt  string   `json:"modified_at"`
		CreatedAt   string   `json:"created_at"`
		ContentRead bool     `json:"content_read"`
		Markers     []string `json:"markers"`
	} `json:"files"`
}

// decodeWindowsFact reads fact data as built by the collector or decoded from the store.
func decodeWindowsFact(data map[string]any, out any) bool {
	raw, err := json.Marshal(data)
	return err == nil && json.Unmarshal(raw, out) == nil
}

func windowsTargetSnapshots(eval core.EvalContext) map[string]Snapshot {
	out := make(map[string]Snapshot)
	for _, f := range eval.FactsOfKind("host.meta") {
		if name, _ := f.Data["hostname"].(string); name != "" && !core.IsExternalVantage(f) {
			out[f.TargetID] = Snapshot{TargetID: f.TargetID, Meta: HostForensicMeta{Hostname: name}}
		}
	}
	return out
}

func evalWindowsWebScripts(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
	hosts := windowsTargetSnapshots(eval)
	now := eval.Now.UTC()
	webUsers := map[string]bool{iisWorkerOwner: true}
	var out []core.Finding
	for _, fact := range eval.FactsOfKind(factWindowsWebRoot) {
		var root windowsWebRootFact
		if !decodeWindowsFact(fact.Data, &root) || root.Path == "" {
			continue
		}
		base := strings.TrimRight(strings.ReplaceAll(root.Path, `\`, "/"), "/")
		owners := make(map[string]string)
		files := make([]webFile, 0, len(root.Files))
		for _, r := range root.Files {
			p := strings.ReplaceAll(r.Path, `\`, "/")
			// The scoring compares paths with case; the collector lists files below the root as written.
			if len(p) <= len(base)+1 || !strings.EqualFold(p[:len(base)], base) || p[len(base)] != '/' {
				continue
			}
			p = base + p[len(base):]
			f := webFile{base: strings.ToLower(path.Base(p))}
			f.WebScript = WebScript{Path: p, Owner: r.Owner, Size: r.Size, SHA256: hostHash(r.SHA256), ContentRead: r.ContentRead}
			f.ModifiedAt, f.mtime = windowsTime(r.ModifiedAt)
			// Windows has no change time; the creation time is the one that a copied-in file cannot carry over.
			f.ChangedAt, f.ctime = windowsTime(r.CreatedAt)
			owners[p] = defaultStr(r.Owner, defaultStr(r.OwnerSID, "Unknown"))
			if r.OwnerSID == sidIUSR || r.OwnerSID == sidNetworkService || strings.HasPrefix(r.OwnerSID, sidAppPoolPrefix) {
				f.Owner = iisWorkerOwner
			}
			family := scriptFamily(f.base)
			for _, m := range r.Markers {
				if hostMarkers[m] != "" && (hostMarkers[m] == family || hostMarkers[m] == "any") {
					f.Markers = appendUniqueStr(f.Markers, m)
				}
			}
			files = append(files, f)
		}
		snap, ok := hosts[fact.TargetID]
		if !ok {
			snap = Snapshot{TargetID: fact.TargetID}
		}
		snap.HostArtifacts = &HostArtifacts{Scripts: scoreWebScripts(files, []WebRoot{{Path: base, Source: "default"}}, webUsers)}
		for i := range snap.HostArtifacts.Scripts {
			s := &snap.HostArtifacts.Scripts[i]
			s.Owner = owners[s.Path]
		}
		for _, f := range evalWebrootScripts(snap, hostPolicy{}, now) {
			f.RuleID = RuleWindowsWebScriptID
			// The commands of the shared builder are for a POSIX shell.
			f.Remediation.Commands = nil
			f.Fingerprint = ""
			f.EnsureFingerprint(strings.ToLower(f.Asset.Location))
			out = append(out, f)
		}
	}
	return out, nil
}

func windowsTime(s string) (time.Time, int64) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, 0
	}
	return t.UTC(), t.Unix()
}

func evalWindowsProbes(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
	hosts := windowsTargetSnapshots(eval)
	paths := make(map[string][]map[string]any)
	var order []string
	for _, fact := range eval.FactsOfKind(factWindowsProbeArtifact) {
		p, _ := fact.Data["path"].(string)
		if p == "" {
			continue
		}
		if paths[fact.TargetID] == nil {
			order = append(order, fact.TargetID)
		}
		kind, _ := fact.Data["kind"].(string)
		modified, _ := fact.Data["modified_at"].(string)
		paths[fact.TargetID] = append(paths[fact.TargetID], map[string]any{"path": p, "kind": kind, "modified_at": defaultStr(modified, "Unknown")})
	}
	var out []core.Finding
	for _, id := range order {
		snap, ok := hosts[id]
		if !ok {
			snap = Snapshot{TargetID: id}
		}
		items := paths[id]
		first, _ := items[0]["path"].(string)
		count := len(items)
		if count > maxHostFindingFiles {
			items = items[:maxHostFindingFiles]
		}
		out = append(out, newHostFinding(snap, eval.Now.UTC(), hostFindingSpec{
			ruleID: RuleWindowsProbeArtifactID, title: "Attack agent probe file: " + aiTitleText(first),
			severity: core.RiskHigh, impact: core.ImpactServiceCompromise,
			assetType: "file", assetKey: "probe:files", assetName: aiPathText(first), location: first,
			reach: core.ReachLocalOnly, sources: []string{"file_names"},
			attackPath: []string{fmt.Sprintf("%s (modified=%v)", aiPathText(first), items[0]["modified_at"])},
			template:   TemplateReviewProbeArtifactID, params: map[string]string{"path": first},
			notes:       "Record owner, times and hashes before removing the files. Review the sessions and requests of the owner account at that time.",
			explanation: fmt.Sprintf("%d path(s) match names that an automated attack framework uses for its working directory and write tests.", count),
			evidence:    map[string]any{"file_count": count, "files": items, "file_path": first},
			mitre:       []string{"T1105"}, seed: "files",
		}))
	}
	return out, nil
}
