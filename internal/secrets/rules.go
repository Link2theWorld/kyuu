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
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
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
				return evaluateSharedFiles(eval, credfile.ClassComposeFile), nil
			},
		},
		core.RuleFunc{
			RuleID:     RuleStaticEnvToken,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateSharedFiles(eval, credfile.ClassDotenv), nil
			},
		},
		core.RuleFunc{
			RuleID:     RuleSecretInGit,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateSecretsInGit(eval), nil
			},
		},
		core.RuleFunc{
			RuleID:     RuleSecretOnWebsite,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateSecretsOnWebsites(eval), nil
			},
		},
		core.RuleFunc{
			RuleID:     RuleDefaultPassword,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return evaluateDefaultPasswords(eval), nil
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
	targetID         string
	location         string
	line             int
	keyName          string
	secretKind       string
	scope            core.AssetScope
	valueSHA256      string
	estimatedAgeDays int
	inRepository     bool
	ownerUID         int
	pathIsFixed      bool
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
		inRepository, _ := boolVal(f.Data, "in_repository")
		owner, _ := intVal(f.Data, "owner_uid")
		fixed, _ := boolVal(f.Data, "path_is_fixed")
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
		dedupKey := fmt.Sprintf("%s|%s|%d|%s|%s", f.TargetID, loc, line, keyName, valHash)
		if seen[dedupKey] {
			continue
		}
		seen[dedupKey] = true

		records = append(records, secretFactRecord{
			targetID:         f.TargetID,
			location:         loc,
			line:             line,
			keyName:          keyName,
			secretKind:       kind,
			scope:            rawScope,
			valueSHA256:      valHash,
			estimatedAgeDays: age,
			inRepository:     inRepository,
			ownerUID:         owner,
			pathIsFixed:      fixed,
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

func evaluateHardcodedRepoSecrets(eval core.EvalContext) ([]core.Finding, error) {
	records := collectSecretRecords(eval)
	now := evalNow(eval)
	var findings []core.Finding

	for _, rec := range records {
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
			"in_repository":      rec.inRepository,
		}
		if !rec.inRepository {
			ev["owner_uid"], ev["path_is_fixed"] = rec.ownerUID, rec.pathIsFixed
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
