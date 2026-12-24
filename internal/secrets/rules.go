package secrets

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

const (
	// ModuleID is the canonical Module 2 static secrets identifier.
	ModuleID = "module-2-secrets"

	RulePlaintextComposeCredential = "secrets.plaintext_compose_credential"
	RuleStaticEnvToken             = "secrets.static_env_token"
	RuleHardcodedRepoSecret        = "secrets.hardcoded_repo_secret"
)

// DefaultRules returns all deterministic Module 2 static secret rules.
func DefaultRules() []core.Rule {
	return []core.Rule{
		core.RuleFunc{
			RuleID:     RulePlaintextComposeCredential,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateComposeCredentials(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleStaticEnvToken,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateEnvStaticTokens(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleHardcodedRepoSecret,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateHardcodedRepoSecrets(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleCredentialFile,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateCredentialFiles(eval)
			},
		},
		core.RuleFunc{
			RuleID:     RuleLLMGatewayKey,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateLLMGatewayConfigs(eval)
			},
		},
	}
}

// RegisterRules registers all deterministic Module 2 secret rules into reg.
func RegisterRules(reg *core.Registry) error {
	if reg == nil {
		return fmt.Errorf("secrets: nil registry")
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

// RegisterAll registers ScannerCollector and all Module 2 secret rules into reg.
func RegisterAll(reg *core.Registry) error {
	if reg == nil {
		return fmt.Errorf("secrets: nil registry")
	}
	if _, exists := reg.Collector(CollectorIDScanner); !exists {
		if err := reg.RegisterCollector(NewScannerCollector()); err != nil {
			return err
		}
	}
	return RegisterRules(reg)
}

type secretFactRecord struct {
	targetID             string
	location             string
	line                 int
	keyName              string
	secretKind           string
	scope                core.AssetScope
	valueSHA256          string
	embeddedSecretSHA256 string
	estimatedAgeDays     int
}

func collectSecretRecords(eval core.EvalContext) []secretFactRecord {
	var records []secretFactRecord
	seen := make(map[string]bool)

	for _, f := range eval.FactsOfKind(FactKindSecretMetadata) {
		loc := strings.TrimSpace(strVal(f.Data, "location"))
		keyName := strings.TrimSpace(strVal(f.Data, "key_name"))
		valHash := strings.TrimSpace(strVal(f.Data, "value_sha256"))
		if f.TargetID == "" || loc == "" || valHash == "" {
			continue
		}
		line, _ := intVal(f.Data, "line")
		age, _ := intVal(f.Data, "estimated_age_days")
		kind := strings.TrimSpace(strVal(f.Data, "secret_kind"))
		if kind == "" {
			kind, _ = classifySensitiveKeyName(keyName, "placeholder_len_12")
			if kind == "" {
				kind = KindStaticSecret
			}
		}
		rawScope := core.AssetScope(strings.TrimSpace(strVal(f.Data, "scope")))
		if !rawScope.Valid() {
			rawScope = ClassifyPathScope(loc, nil)
		}
		// Enforce scope invariants: Compose is repo, runtime .env is host.
		if IsComposeFilename(loc) {
			rawScope = core.AssetScopeRepo
		} else if isDotEnvFilename(loc) && strVal(f.Data, "scope") == "" {
			rawScope = core.AssetScopeHost
		}

		dedupKey := fmt.Sprintf("%s|%s|%d|%s|%s", f.TargetID, loc, line, keyName, valHash)
		if seen[dedupKey] {
			continue
		}
		seen[dedupKey] = true

		records = append(records, secretFactRecord{
			targetID:             f.TargetID,
			location:             loc,
			line:                 line,
			keyName:              keyName,
			secretKind:           kind,
			scope:                rawScope,
			valueSHA256:          valHash,
			embeddedSecretSHA256: strings.TrimSpace(strVal(f.Data, "embedded_secret_sha256")),
			estimatedAgeDays:     age,
		})
	}

	sort.Slice(records, func(i, j int) bool {
		if records[i].targetID != records[j].targetID {
			return records[i].targetID < records[j].targetID
		}
		if records[i].location != records[j].location {
			return records[i].location < records[j].location
		}
		if records[i].line != records[j].line {
			return records[i].line < records[j].line
		}
		return records[i].keyName < records[j].keyName
	})
	return records
}

func evaluateComposeCredentials(eval core.EvalContext) ([]core.Finding, error) {
	records := collectSecretRecords(eval)
	now := evalNow(eval)

	// Group by (targetID, composeLocation) and deduplicate identical underlying credentials
	// (e.g. DATABASE_URL embedding the exact same password hash as POSTGRES_PASSWORD across services).
	type groupKey struct {
		targetID string
		location string
	}
	byFile := make(map[groupKey][]secretFactRecord)
	var fileOrder []groupKey

	for _, rec := range records {
		if !IsComposeFilename(rec.location) {
			continue
		}
		gk := groupKey{targetID: rec.targetID, location: rec.location}
		if _, exists := byFile[gk]; !exists {
			fileOrder = append(fileOrder, gk)
		}
		byFile[gk] = append(byFile[gk], rec)
	}

	var findings []core.Finding
	for _, gk := range fileOrder {
		fileRecs := byFile[gk]
		chosen := deduplicateComposeRecords(fileRecs)

		for _, rec := range chosen {
			base := filepath.Base(rec.location)
			title := fmt.Sprintf("Plaintext credential %s · %s", rec.keyName, base)
			if rec.secretKind == KindDatabasePassword || rec.secretKind == KindDatabaseConnectionURI || rec.secretKind == "database_connection_url" || isDatabaseKeyName(rec.keyName) {
				title = fmt.Sprintf("Plaintext DB password · %s", base)
			}

			assetID := fmt.Sprintf("%s:repo:%s:%d", rec.targetID, rec.location, rec.line)
			if rec.line <= 0 {
				assetID = fmt.Sprintf("%s:repo:%s", rec.targetID, rec.location)
			}

			ev := map[string]any{
				"zt_law":             string(core.LawZT01),
				"path":               rec.location,
				"location":           rec.location,
				"line":               rec.line,
				"key_name":           rec.keyName,
				"secret_kind":        rec.secretKind,
				"value_sha256":       rec.valueSHA256,
				"estimated_age_days": rec.estimatedAgeDays,
			}

			f := core.Finding{
				RuleID:   RulePlaintextComposeCredential,
				Module:   ModuleID,
				Title:    title,
				Severity: core.RiskHigh,
				Impact:   core.ImpactDataExposure,
				Asset: core.Asset{
					Type:     "file",
					ID:       assetID,
					Name:     base,
					Host:     rec.targetID,
					Location: fmt.Sprintf("%s:%d", rec.location, rec.line),
					Scope:    core.AssetScopeRepo,
				},
				Reachability: core.Reachability{
					Level:   core.ReachLocalOnly,
					Sources: []string{"compose_config"},
				},
				Status:      core.StatusNew,
				FirstSeenAt: now,
				LastSeenAt:  now,
			}
			f.SetEvidence(ev)
			f.EnsureFingerprint(rec.keyName + ":" + rec.valueSHA256)
			attachSingleRemediation(&f)
			findings = append(findings, f)
		}
	}

	return findings, nil
}

func deduplicateComposeRecords(recs []secretFactRecord) []secretFactRecord {
	// Prefer explicit credential env keys (e.g. POSTGRES_PASSWORD at first definition line)
	// over derived connection URIs (e.g. DATABASE_URL) sharing the same password hash.
	directByHash := make(map[string]secretFactRecord)
	for _, r := range recs {
		if r.secretKind != KindDatabaseConnectionURI {
			if existing, ok := directByHash[r.valueSHA256]; !ok || r.line < existing.line {
				directByHash[r.valueSHA256] = r
			}
		}
	}

	var result []secretFactRecord
	emittedHashes := make(map[string]bool)
	for _, r := range recs {
		if r.secretKind == KindDatabaseConnectionURI && r.embeddedSecretSHA256 != "" {
			if _, coveredByDirect := directByHash[r.embeddedSecretSHA256]; coveredByDirect {
				continue
			}
		}
		canonicalHash := r.valueSHA256
		if r.secretKind != KindDatabaseConnectionURI {
			if first, ok := directByHash[canonicalHash]; ok && first.line != r.line {
				continue
			}
		}
		if emittedHashes[canonicalHash] {
			continue
		}
		emittedHashes[canonicalHash] = true
		result = append(result, r)
	}
	return result
}

func evaluateEnvStaticTokens(eval core.EvalContext) ([]core.Finding, error) {
	records := collectSecretRecords(eval)
	now := evalNow(eval)

	type envGroupKey struct {
		targetID string
		location string
	}
	byEnv := make(map[envGroupKey][]secretFactRecord)
	var order []envGroupKey

	for _, rec := range records {
		if !isDotEnvFilename(rec.location) {
			continue
		}
		if !isStaticTokenRecord(rec) {
			continue
		}
		gk := envGroupKey{targetID: rec.targetID, location: rec.location}
		if _, exists := byEnv[gk]; !exists {
			order = append(order, gk)
		}
		byEnv[gk] = append(byEnv[gk], rec)
	}

	var findings []core.Finding
	for _, gk := range order {
		recs := byEnv[gk]
		var (
			keys       []string
			lines      []int
			hashes     []string
			kinds      []string
			maxAge     int
			highImpact bool
		)
		seenKey := make(map[string]bool)
		for _, r := range recs {
			if seenKey[r.keyName+"|"+r.valueSHA256] {
				continue
			}
			seenKey[r.keyName+"|"+r.valueSHA256] = true
			keys = append(keys, r.keyName)
			if r.line > 0 {
				lines = append(lines, r.line)
			}
			hashes = append(hashes, r.valueSHA256)
			kinds = append(kinds, r.secretKind)
			if r.estimatedAgeDays > maxAge {
				maxAge = r.estimatedAgeDays
			}
			switch r.secretKind {
			case KindAWSAccessKey, KindAWSSecretKey, "cloud_access_key", KindPEMPrivateKey, KindStripeAPIKey, KindGitHubToken:
				highImpact = true
			}
		}
		if len(keys) == 0 {
			continue
		}

		base := filepath.Base(gk.location)
		title := fmt.Sprintf("Long-lived static tokens · %s", base)
		if len(keys) == 1 {
			title = fmt.Sprintf("Long-lived static token · %s", base)
		}

		severity := core.RiskMedium
		impact := core.ImpactServiceCompromise
		if highImpact {
			severity = core.RiskHigh
			impact = core.ImpactDataExposure
		}

		scope := core.AssetScopeHost
		if recs[0].scope == core.AssetScopeRepo && !isDotEnvFilename(gk.location) {
			scope = core.AssetScopeRepo
		}

		// Note: every key name in ev is verified safe for core.ValidateEvidence (zero raw secret keys/values).
		ev := map[string]any{
			"zt_law":             string(core.LawZT01),
			"path":               gk.location,
			"location":           gk.location,
			"keys":               keys,
			"lines":              lines,
			"secret_kind":        kinds[0],
			"item_kinds":         kinds,
			"value_sha256":       hashes[0],
			"item_hashes":        hashes,
			"estimated_age_days": maxAge,
		}

		assetID := fmt.Sprintf("%s:file:%s", gk.targetID, gk.location)
		f := core.Finding{
			RuleID:   RuleStaticEnvToken,
			Module:   ModuleID,
			Title:    title,
			Severity: severity,
			Impact:   impact,
			Asset: core.Asset{
				Type:     "file",
				ID:       assetID,
				Name:     base,
				Host:     gk.targetID,
				Location: gk.location,
				Scope:    scope,
			},
			Reachability: core.Reachability{
				Level:   core.ReachLocalOnly,
				Sources: []string{"env_file"},
			},
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		f.SetEvidence(ev)
		f.EnsureFingerprint(strings.Join(hashes, ","))
		attachSingleRemediation(&f)
		findings = append(findings, f)
	}

	return findings, nil
}

func evaluateHardcodedRepoSecrets(eval core.EvalContext) ([]core.Finding, error) {
	records := collectSecretRecords(eval)
	now := evalNow(eval)
	var findings []core.Finding

	for _, rec := range records {
		if IsComposeFilename(rec.location) || isDotEnvFilename(rec.location) {
			continue
		}
		base := filepath.Base(rec.location)
		severity := core.RiskHigh
		switch rec.secretKind {
		case KindAWSAccessKey, KindAWSSecretKey, KindPEMPrivateKey, KindStripeAPIKey, KindGitHubToken:
			severity = core.RiskCritical
		}

		scope := rec.scope
		if !scope.Valid() {
			scope = core.AssetScopeRepo
		}
		scopeLabel := string(scope)
		assetID := fmt.Sprintf("%s:%s:%s:%d", rec.targetID, scopeLabel, rec.location, rec.line)

		ev := map[string]any{
			"zt_law":             string(core.LawZT01),
			"path":               rec.location,
			"location":           rec.location,
			"line":               rec.line,
			"key_name":           rec.keyName,
			"secret_kind":        rec.secretKind,
			"value_sha256":       rec.valueSHA256,
			"estimated_age_days": rec.estimatedAgeDays,
		}

		f := core.Finding{
			RuleID:   RuleHardcodedRepoSecret,
			Module:   ModuleID,
			Title:    fmt.Sprintf("Hardcoded %s · %s", humanSecretKind(rec.secretKind), base),
			Severity: severity,
			Impact:   core.ImpactDataExposure,
			Asset: core.Asset{
				Type:     "file",
				ID:       assetID,
				Name:     base,
				Host:     rec.targetID,
				Location: fmt.Sprintf("%s:%d", rec.location, rec.line),
				Scope:    scope,
			},
			Reachability: core.Reachability{
				Level:   core.ReachLocalOnly,
				Sources: []string{"secret_scanner"},
			},
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		f.SetEvidence(ev)
		f.EnsureFingerprint(rec.keyName + ":" + rec.valueSHA256)
		attachSingleRemediation(&f)
		findings = append(findings, f)
	}

	return findings, nil
}

func isStaticTokenRecord(rec secretFactRecord) bool {
	switch rec.secretKind {
	case KindLongLivedJWTSecret, KindLongLivedAPIToken,
		KindAWSAccessKey, KindAWSSecretKey, "cloud_access_key",
		KindGitHubToken, KindSlackToken, KindStripeAPIKey, KindAIAPIKey,
		KindPEMPrivateKey, KindStaticSecret:
		return true
	case KindDatabasePassword, KindDatabaseConnectionURI, "database_connection_url":
		return false
	}
	upper := strings.ToUpper(rec.keyName)
	if isDatabaseKeyName(upper) || upper == "DATABASE_URL" || strings.HasSuffix(upper, "_DATABASE_URL") {
		return false
	}
	for _, tok := range []string{"TOKEN", "JWT", "API_KEY", "APIKEY", "ACCESS_KEY", "SIGNING_SECRET", "CLIENT_SECRET", "WEBHOOK_SECRET", "PRIVATE_KEY"} {
		if strings.Contains(upper, tok) {
			return true
		}
	}
	return false
}

func isDatabaseKeyName(keyName string) bool {
	upper := strings.ToUpper(strings.TrimSpace(keyName))
	switch upper {
	case "POSTGRES_PASSWORD", "MYSQL_PASSWORD", "MYSQL_ROOT_PASSWORD",
		"MARIADB_PASSWORD", "MONGO_INITDB_ROOT_PASSWORD", "REDIS_PASSWORD",
		"DB_PASSWORD", "DB_PASS", "DATABASE_PASSWORD":
		return true
	default:
		return false
	}
}

func humanSecretKind(kind string) string {
	switch kind {
	case KindAWSAccessKey, KindAWSSecretKey:
		return "AWS key"
	case KindGitHubToken:
		return "GitHub token"
	case KindSlackToken:
		return "Slack token"
	case KindStripeAPIKey:
		return "Stripe key"
	case KindAIAPIKey:
		return "API key"
	case KindPEMPrivateKey:
		return "private key"
	case KindDatabasePassword, KindDatabaseConnectionURI:
		return "DB credential"
	default:
		return "credential"
	}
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
	if s, ok := m[key].(string); ok {
		return s
	}
	return ""
}

func intVal(m map[string]any, key string) (int, bool) {
	if m == nil {
		return 0, false
	}
	switch v := m[key].(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		return int(v), true
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return n, true
		}
	}
	return 0, false
}
