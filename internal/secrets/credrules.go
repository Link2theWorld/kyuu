package secrets

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
)

// Credential file rules (ZT-01). Inputs are secret.credential_file facts, which hold only
// key names, line numbers, value shapes and truncated SHA-256 fingerprints.
const (
	RuleCredentialFile = "secrets.credential_file"
	RuleLLMGatewayKey  = "secrets.llm_gateway_key"
)

// defaultGatewayMasterKeys are fingerprints of LiteLLM's documented example master key.
var defaultGatewayMasterKeys = map[string]bool{
	credfile.Fingerprint([]byte("sk-" + "1234")): true,
}

type credEntryRec struct {
	keyName     string
	line        int
	status      string
	valueKind   string
	secretKind  string
	fingerprint string
}

type credDirRec struct {
	path string
	mode string
	uid  int
	gid  int
}

type credFileRec struct {
	targetID        string
	collector       string
	factID          string
	path            string
	class           string
	homeUser        string
	mode            string
	uid             int
	gid             int
	ageDays         int
	worldReadable   bool
	groupReadable   bool
	worldAccessible bool
	truncated       bool
	pathIsFixed     bool // nobody but root can replace the file
	scanMode        string
	// The group of the file, the accounts that work with it, and a group that has all of them.
	group, sharedGroup string
	usedBy             []string
	parents            []credDirRec
	entries            []credEntryRec
}

func (r credFileRec) inline() []credEntryRec {
	var out []credEntryRec
	for _, e := range r.entries {
		if e.status == credfile.StatusInline && !isNoKey(e.keyName, e.fingerprint) {
			out = append(out, e)
		}
	}
	return out
}

func (r credFileRec) countStatus(status string) int {
	n := 0
	for _, e := range r.entries {
		if e.status == status {
			n++
		}
	}
	return n
}

func scanModeRank(mode string) int {
	switch mode {
	case "protected":
		return 4
	case "root":
		return 3
	case "local", "fixture":
		return 2
	case "user":
		return 1
	}
	return 0
}

// collectCredFileRecords reads credential file facts, keeping one record per target and
// path (a privileged scan wins over an unprivileged one).
func collectCredFileRecords(eval core.EvalContext) []credFileRec {
	best := make(map[string]credFileRec)
	for _, f := range eval.FactsOfKind(credfile.FactKindCredentialFile) {
		rec, ok := parseCredFileFact(f)
		if !ok {
			continue
		}
		key := rec.targetID + "\x00" + rec.path
		prev, seen := best[key]
		if !seen || betterCredRecord(rec, prev) {
			best[key] = rec
		}
	}
	out := make([]credFileRec, 0, len(best))
	for _, r := range best {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].targetID != out[j].targetID {
			return out[i].targetID < out[j].targetID
		}
		return out[i].path < out[j].path
	})
	return out
}

func betterCredRecord(a, b credFileRec) bool {
	if ra, rb := scanModeRank(a.scanMode), scanModeRank(b.scanMode); ra != rb {
		return ra > rb
	}
	if a.collector != b.collector {
		return a.collector < b.collector
	}
	return a.factID < b.factID
}

func parseCredFileFact(f core.Fact) (credFileRec, bool) {
	rec := credFileRec{
		targetID:  strings.TrimSpace(f.TargetID),
		collector: f.Collector,
		factID:    f.ID,
		path:      strings.TrimSpace(strVal(f.Data, "path")),
		class:     strings.TrimSpace(strVal(f.Data, "file_class")),
		homeUser:  strVal(f.Data, "home_user"),
		mode:      credfile.NormalizeMode(strVal(f.Data, "mode")),
		scanMode:  strVal(f.Data, "scan_mode"),
	}
	if rec.targetID == "" || rec.path == "" || !credfile.IsKnownClass(rec.class) {
		return rec, false
	}
	rec.uid = intOr(f.Data, "uid", -1)
	rec.gid = intOr(f.Data, "gid", -1)
	rec.ageDays = intOr(f.Data, "estimated_age_days", 0)
	rec.worldReadable, _ = boolVal(f.Data, "world_readable")
	rec.groupReadable, _ = boolVal(f.Data, "group_readable")
	rec.worldAccessible, _ = boolVal(f.Data, "world_accessible")
	rec.truncated, _ = boolVal(f.Data, "truncated")
	rec.pathIsFixed, _ = boolVal(f.Data, "path_is_fixed")
	rec.group, rec.sharedGroup = strVal(f.Data, "group_name"), strVal(f.Data, "shared_group_name")
	rec.usedBy = strSlice(f.Data, "used_by")
	for _, m := range mapSlice(f.Data["parent_dirs"]) {
		rec.parents = append(rec.parents, credDirRec{
			path: strVal(m, "path"),
			mode: credfile.NormalizeMode(strVal(m, "mode")),
			uid:  intOr(m, "uid", -1),
			gid:  intOr(m, "gid", -1),
		})
	}
	for _, m := range mapSlice(f.Data["entries"]) {
		e := credEntryRec{
			keyName:     strVal(m, "key_name"),
			line:        intOr(m, "line", 0),
			status:      strVal(m, "status"),
			valueKind:   strVal(m, "value_kind"),
			secretKind:  strVal(m, "secret_kind"),
			fingerprint: strVal(m, "fingerprint"),
		}
		if e.keyName == "" || e.status == "" {
			continue
		}
		if e.status != credfile.StatusRef && e.secretKind == "" {
			e.secretKind = credfile.SecretKindFor(rec.class, e.keyName, e.valueKind)
		}
		rec.entries = append(rec.entries, e)
	}
	return rec, true
}

var highImpactCredKinds = map[string]bool{
	KindAWSAccessKey:                  true,
	KindAWSSecretKey:                  true,
	KindGitHubToken:                   true,
	KindPEMPrivateKey:                 true,
	KindDatabaseConnectionURI:         true,
	credfile.KindCloudCredential:      true,
	credfile.KindKubernetesCredential: true,
	credfile.KindLLMGatewayMasterKey:  true,
}

var riskOrder = []core.RiskLevel{core.RiskLow, core.RiskMedium, core.RiskHigh, core.RiskCritical}

func raiseRisk(r core.RiskLevel, steps int) core.RiskLevel {
	pos := 0
	for i, l := range riskOrder {
		if l == r {
			pos = i
		}
	}
	pos += steps
	if pos >= len(riskOrder) {
		pos = len(riskOrder) - 1
	}
	return riskOrder[pos]
}

func credClassLabel(class string) string {
	switch class {
	case credfile.ClassClaudeCode:
		return "Claude Code OAuth tokens"
	case credfile.ClassClaudeConfig:
		return "Claude Code config secrets"
	case credfile.ClassCodexCLI:
		return "Codex CLI tokens"
	case credfile.ClassMCPConfig:
		return "MCP server secrets"
	case credfile.ClassGcloudADC:
		return "gcloud ADC credentials"
	case credfile.ClassAWSCLI:
		return "AWS CLI credentials"
	case credfile.ClassAzureCLI:
		return "Azure CLI credentials"
	case credfile.ClassOCICLI:
		return "OCI CLI credentials"
	case credfile.ClassOCIAPIKey:
		return "OCI API private key"
	case credfile.ClassKubeconfig:
		return "kubeconfig credentials"
	case credfile.ClassGitCredentials:
		return "git credential store"
	case credfile.ClassSSHPrivateKey:
		return "SSH private key"
	case credfile.ClassLLMGateway:
		return "LLM gateway secrets"
	}
	return "credentials"
}

func credFileTitle(rec credFileRec, ex *credExposure) string {
	label := credClassLabel(rec.class)
	if ex != nil {
		return fmt.Sprintf("%s readable by %s · %s", upperFirst(label), ex.service, rec.path)
	}
	return fmt.Sprintf("World-readable %s · %s", label, rec.path)
}

func upperFirst(s string) string {
	if s == "" || s[0] < 'a' || s[0] > 'z' || strings.HasPrefix(s, "gcloud") {
		return s
	}
	return string(s[0]-'a'+'A') + s[1:]
}

// credEvidence builds metadata-only evidence shared by both rules.
func credEvidence(rec credFileRec, inline []credEntryRec, ex *credExposure) map[string]any {
	keys := make([]string, 0, len(inline))
	lines := make([]int, 0, len(inline))
	kinds := make([]string, 0, len(inline))
	fps := make([]string, 0, len(inline))
	seenKey := make(map[string]bool, len(inline))
	for _, e := range inline {
		// YAML list items share a key path; list each name once.
		if !seenKey[e.keyName] {
			seenKey[e.keyName] = true
			keys = append(keys, e.keyName)
		}
		if e.line > 0 {
			lines = append(lines, e.line)
		}
		kinds = append(kinds, e.secretKind)
		if e.fingerprint != "" {
			fps = append(fps, e.fingerprint)
		}
	}
	primary := ""
	for _, k := range kinds {
		if highImpactCredKinds[k] {
			primary = k
			break
		}
	}
	if primary == "" && len(kinds) > 0 {
		primary = kinds[0]
	}
	ev := map[string]any{
		"zt_law":             string(core.LawZT01),
		"path":               rec.path,
		"location":           rec.path,
		"file_class":         rec.class,
		"keys":               keys,
		"lines":              lines,
		"secret_kind":        primary,
		"item_kinds":         kinds,
		"item_fingerprints":  fps,
		"mode":               rec.mode,
		"owner_uid":          rec.uid,
		"owner_gid":          rec.gid,
		"home_user":          rec.homeUser,
		"world_readable":     rec.worldReadable,
		"group_readable":     rec.groupReadable,
		"world_accessible":   rec.worldAccessible,
		"inline_count":       len(inline),
		"ref_count":          rec.countStatus(credfile.StatusRef),
		"encrypted_count":    rec.countStatus(credfile.StatusEncrypted),
		"estimated_age_days": rec.ageDays,
		"scan_mode":          rec.scanMode,
	}
	if rec.truncated {
		ev["truncated"] = true
	}
	if rec.pathIsFixed {
		ev["path_is_fixed"] = true
	}
	if rec.group != "" {
		ev["group_name"] = rec.group
	}
	if len(rec.usedBy) > 0 {
		ev["used_by"], ev["shared_group_name"] = rec.usedBy, rec.sharedGroup
	}
	if ex != nil {
		ev["exposed_service"] = ex.service
		ev["exposed_port"] = ex.port
		ev["exposure_basis"] = ex.basis
		if ex.user != "" {
			ev["service_user"] = ex.user
		}
	}
	return ev
}

// credFingerprintKey keeps the finding stable across token refreshes: path, class and the
// sorted names of inline keys (values are not part of the identity).
func credFingerprintKey(rec credFileRec, inline []credEntryRec) string {
	names := make([]string, 0, len(inline))
	for _, e := range inline {
		names = append(names, e.keyName)
	}
	sort.Strings(names)
	return rec.path + "|" + rec.class + "|" + strings.Join(names, ",")
}

func credFinding(ruleID string, rec credFileRec, title string, sev core.RiskLevel, impact core.ImpactLevel, ev map[string]any, ex *credExposure, eval core.EvalContext) core.Finding {
	reach := core.Reachability{Level: core.ReachLocalOnly, Sources: []string{"credential_file"}}
	var attack []string
	if ex != nil {
		reach = core.Reachability{
			Level:    ex.reach.Level,
			Verified: ex.reach.Verified,
			Sources:  []string{"credential_file", "ai_service"},
			Detail:   ex.detail(),
		}
		attack = []string{
			fmt.Sprintf("internet-facing %s on port %d (%s)", ex.service, ex.port, ex.reach.Level),
		}
		switch {
		case ex.user != "":
			attack = append(attack, fmt.Sprintf("service runs as %s", ex.user))
		case ex.basis == "container_mount":
			attack = append(attack, "container mounts the host path")
		}
		attack = append(attack, fmt.Sprintf("reads %s", rec.path))
	}
	at := evalNow(eval)
	f := core.Finding{
		RuleID:   ruleID,
		Module:   ModuleID,
		Title:    title,
		Severity: sev,
		Impact:   impact,
		Asset: core.Asset{
			Type:     "file",
			ID:       fmt.Sprintf("%s:file:%s", rec.targetID, rec.path),
			Name:     path.Base(rec.path),
			Host:     rec.targetID,
			Location: rec.path,
			Scope:    core.AssetScopeHost,
		},
		Reachability: reach,
		AttackPath:   attack,
		Remediation:  core.RemediationPlan{TemplateID: remediation.TemplateZT01EnvTokenRotate},
		Status:       core.StatusNew,
		FirstSeenAt:  at,
		LastSeenAt:   at,
	}
	if eval.TargetPlatform(rec.targetID) == core.PlatformWindows {
		ev["platform"] = core.PlatformWindows
	}
	f.SetEvidence(ev)
	return f
}

func evaluateCredentialFiles(eval core.EvalContext) ([]core.Finding, error) {
	recs := collectCredFileRecords(eval)
	if len(recs) == 0 {
		return nil, nil
	}
	idx := newExposureIndex(eval)
	var findings []core.Finding
	for _, rec := range recs {
		if rec.class == credfile.ClassLLMGateway {
			continue
		}
		inline := rec.inline()
		// A key in a file that only its owner reads is how these tools work.
		ex := idx.exposure(rec)
		if len(inline) == 0 || ex == nil && !rec.worldAccessible {
			continue
		}
		sev, impact := core.RiskMedium, core.ImpactServiceCompromise
		for _, e := range inline {
			if highImpactCredKinds[e.secretKind] {
				sev, impact = core.RiskHigh, core.ImpactDataExposure
				break
			}
		}
		f := credFinding(RuleCredentialFile, rec, credFileTitle(rec, ex), raiseRisk(sev, 1), impact, credEvidence(rec, inline, ex), ex, eval)
		f.EnsureFingerprint(credFingerprintKey(rec, inline))
		attachSingleRemediation(&f)
		findings = append(findings, f)
	}
	return findings, nil
}

func evaluateLLMGatewayConfigs(eval core.EvalContext) ([]core.Finding, error) {
	recs := collectCredFileRecords(eval)
	if len(recs) == 0 {
		return nil, nil
	}
	idx := newExposureIndex(eval)
	var findings []core.Finding
	for _, rec := range recs {
		if rec.class != credfile.ClassLLMGateway {
			continue
		}
		inline := rec.inline()
		if len(inline) == 0 {
			continue
		}
		defaultMaster := false
		for _, e := range inline {
			defaultMaster = defaultMaster || e.secretKind == credfile.KindLLMGatewayMasterKey && defaultGatewayMasterKeys[e.fingerprint]
		}
		// The gateway needs the keys in its configuration.
		if !defaultMaster && !rec.worldAccessible {
			continue
		}
		ex := idx.gatewayService(rec.targetID)
		if ex == nil {
			ex = idx.exposure(rec)
		}

		title := fmt.Sprintf("World-readable %s · %s", credClassLabel(rec.class), rec.path)
		if defaultMaster {
			title = fmt.Sprintf("LLM gateway uses the default master key · %s", rec.path)
		}
		steps := 0
		if defaultMaster {
			steps++
		}
		if ex != nil {
			steps++
		}
		ev := credEvidence(rec, inline, ex)
		ev["default_master_key"] = defaultMaster
		f := credFinding(RuleLLMGatewayKey, rec, title, raiseRisk(core.RiskHigh, steps), core.ImpactServiceCompromise, ev, ex, eval)
		f.EnsureFingerprint(credFingerprintKey(rec, inline))
		attachSingleRemediation(&f)
		findings = append(findings, f)
	}
	return findings, nil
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

func intOr(m map[string]any, key string, def int) int {
	if v, ok := intVal(m, key); ok {
		return v
	}
	return def
}

func mapSlice(v any) []map[string]any {
	switch tv := v.(type) {
	case []map[string]any:
		return tv
	case []any:
		out := make([]map[string]any, 0, len(tv))
		for _, item := range tv {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	}
	return nil
}

func strSlice(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	switch tv := m[key].(type) {
	case []string:
		return tv
	case []any:
		out := make([]string, 0, len(tv))
		for _, item := range tv {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
