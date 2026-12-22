package app

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloud"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// signInDetectionRetention keeps a sign-in detection after its events leave the lookback window. Without
// it, a finding would be marked fixed, and its ticket closed, one lookback (24h by default) after the
// attack. Seven days is KYUU's own choice; it matches the longest lookback.
const signInDetectionRetention = core.MaxIdPSignInLookback

// signInLogSource builds the opt-in sign-in log source of one cloud.idps entry. It has its own target ID,
// so its state never affects findings built from the user inventory.
func signInLogSource(idp core.IdPConfig, tenant string, vault *security.Vault, httpClient *http.Client, now func() time.Time) (scopedCollector, error) {
	settings, err := idp.SignInLogs.Resolve()
	if err != nil {
		return scopedCollector{}, err
	}
	col, err := cloud.NewSignInLogCollector(cloud.SignInLogCollectorConfig{
		Provider: idp.Provider, TenantID: idp.TenantID, OrgName: idp.OrgName, BaseURL: idp.BaseURL, AuthScheme: idp.AuthScheme,
		Vault: vault, TokenVaultRef: idp.TokenVaultRef, HTTPClient: httpClient, Settings: settings, Now: now,
	})
	if err != nil {
		return scopedCollector{}, err
	}
	id := strings.ToLower(strings.TrimSpace(idp.Provider)) + ":" + tenant
	return scopedCollector{collector: col, target: core.TargetConfig{ID: id + ":sign_in_logs"}, kind: cloud.SourceKindIdPSignIns, name: id}, nil
}

// retainSignInDetections adds stored sign-in detections of the configured sources to facts for
// signInDetectionRetention. A stored detection also replaces the current one when that only covers the
// part of the same attack still inside the lookback.
func retainSignInDetections(ctx context.Context, st *store.Store, sources *v3Sources, facts []core.Fact, now time.Time) ([]core.Fact, error) {
	var index map[string]int
	for _, sc := range sources.global {
		if sc.kind != cloud.SourceKindIdPSignIns {
			continue
		}
		if index == nil {
			index = make(map[string]int)
			for i, f := range facts {
				if cloud.IsSignInFactKind(f.Kind) {
					index[f.ID] = i
				}
			}
		}
		stored, err := st.ListFacts(ctx, sc.target.ID, "")
		if err != nil {
			return nil, err
		}
		for _, old := range stored {
			last := signInFactTime(old)
			if !cloud.IsSignInFactKind(old.Kind) || last.IsZero() || now.Sub(last) > signInDetectionRetention {
				continue
			}
			if i, ok := index[old.ID]; !ok {
				facts = append(facts, old)
			} else if !signInFactAdds(facts[i], old) {
				facts[i] = old
			}
		}
	}
	return facts, nil
}

// signInFactAdds reports whether current holds anything stored does not: later or more events, or a link
// to an attack found since.
func signInFactAdds(current, stored core.Fact) bool {
	if signInFactTime(current).After(signInFactTime(stored)) {
		return true
	}
	for _, key := range []string{"attempts", "failures", "added", "service_principal_count"} {
		if signInFactCount(current, key) > signInFactCount(stored, key) {
			return true
		}
	}
	now, _ := current.Data["follows_rule"].(string)
	before, _ := stored.Data["follows_rule"].(string)
	return now != "" && before == ""
}

func signInFactTime(f core.Fact) time.Time {
	raw, _ := f.Data["last_seen_at"].(string)
	at, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}
	}
	return at
}

// signInFactCount reads a count from a new fact (int) or a stored one (float64 after JSON).
func signInFactCount(f core.Fact, key string) float64 {
	switch v := f.Data[key].(type) {
	case int:
		return float64(v)
	case float64:
		return v
	}
	return 0
}
