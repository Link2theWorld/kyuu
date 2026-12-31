package traps

import (
	"context"
	"crypto/hmac"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// paramInferenceBaseURL is the TrapSpec param with the decoy inference base URL (traps.inference_decoy.public_base_url).
const paramInferenceBaseURL = "inference_base_url"

// InferenceMatch is a presented API key resolved against the decoy values KYUU issued.
type InferenceMatch struct {
	Trap     core.IssuedTrap
	Kind     string // value kind of the key: openai, llm_gateway, or another decoy value
	SHA256   string // SHA-256 of the presented key
	external *externalUse
}

// External reports whether the key is a per-source value served on an external decoy route.
func (m *InferenceMatch) External() bool {
	return m != nil && m.Trap.Tier == core.TrapTierExternal
}

// Answerable reports whether the inference service answers this key: an active LLM key KYUU issued.
func (m *InferenceMatch) Answerable() bool {
	return m != nil && m.Trap.Active && isInferenceKind(m.Kind)
}

func isInferenceKind(kind string) bool {
	return kind == ValueKindOpenAI || kind == ValueKindLLMGateway
}

// InferenceKey is one decoy key exported for an inference service on another host: a SHA-256, never the key.
type InferenceKey struct {
	SHA256 string        `json:"sha256"`
	Kind   string        `json:"kind"`
	Tier   core.TrapTier `json:"tier"`
	TrapID string        `json:"trap_id"`
}

// maxInferenceKeys bounds an exported or imported key list.
const maxInferenceKeys = 50000

// ValidateInferenceKeys checks an imported key list.
func ValidateInferenceKeys(keys []InferenceKey) error {
	if len(keys) == 0 {
		return errors.New("traps: inference key list is empty")
	}
	if len(keys) > maxInferenceKeys {
		return fmt.Errorf("traps: inference key list has %d keys, maximum %d", len(keys), maxInferenceKeys)
	}
	for i, k := range keys {
		sum, err := hex.DecodeString(k.SHA256)
		if err != nil || len(sum) != 32 {
			return fmt.Errorf("traps: inference key %d: sha256 is not a SHA-256", i)
		}
		if !isInferenceKind(k.Kind) {
			return fmt.Errorf("traps: inference key %d: kind %q must be openai or llm_gateway", i, k.Kind)
		}
		if k.Tier != core.TrapTierInternal && k.Tier != core.TrapTierExternal {
			return fmt.Errorf("traps: inference key %d: tier %q must be internal or external", i, k.Tier)
		}
		if strings.TrimSpace(k.TrapID) == "" || len(k.TrapID) > 96 {
			return fmt.Errorf("traps: inference key %d: trap_id is missing", i)
		}
	}
	return nil
}

// ExportInferenceKeys lists the SHA-256 of every active LLM decoy key: the stored hashes of internal decoys
// and, for per-source external decoys, the values of each network that has read a route so far. Networks
// that read a route later are not in the list until it is exported again.
func (r *Receiver) ExportInferenceKeys(ctx context.Context) ([]InferenceKey, error) {
	if r.cfg.Store == nil {
		return nil, errors.New("traps: inference key export needs the trap store")
	}
	issued, err := r.cfg.Store.ListTraps(ctx, "", true)
	if err != nil {
		return nil, err
	}
	var out []InferenceKey
	add := func(t core.IssuedTrap, kind, sum string) {
		if sum != "" && len(out) < maxInferenceKeys {
			out = append(out, InferenceKey{SHA256: strings.ToLower(sum), Kind: kind, Tier: t.Tier, TrapID: t.ID})
		}
	}
	for _, t := range issued {
		for _, entry := range strings.Split(t.Metadata["credential_sha256s"], ",") {
			if kind, sum, ok := strings.Cut(strings.TrimSpace(entry), ":"); ok && isInferenceKind(kind) {
				add(t, kind, sum)
			}
		}
		if !perSourceEnabled(&t) || len(r.cfg.HMACSecret) == 0 {
			continue
		}
		salt := perSourceSalt(r.cfg.HMACSecret, t.TokenID)
		for _, rn := range r.readerNetworks(ctx, t, r.now()) {
			for _, kind := range []string{ValueKindOpenAI, ValueKindLLMGateway} {
				value, _ := externalValue(salt, kind, rn.Network)
				add(t, kind, sha256HexString(value))
			}
		}
	}
	return out, nil
}

// SetInferenceKeys adds imported keys to the ones in the trap store. Call it before the receiver serves.
func (r *Receiver) SetInferenceKeys(keys []InferenceKey) error {
	if err := ValidateInferenceKeys(keys); err != nil {
		return err
	}
	r.inferenceKeys = append([]InferenceKey(nil), keys...)
	return nil
}

// MatchInferenceKey resolves a presented API key by the stored SHA-256, then as a per-source value, then
// against imported keys. Comparisons are constant time. It returns nil for a key KYUU did not issue.
func (r *Receiver) MatchInferenceKey(ctx context.Context, presented string) *InferenceMatch {
	ctx = context.WithoutCancel(ctx) // as in ServeHTTP
	presented = strings.TrimSpace(presented)
	if presented == "" {
		return nil
	}
	sum := sha256HexString(presented)
	if t, _, kind := r.resolveIssuedTrapKind(ctx, "", sum); t != nil && kind != "" {
		return &InferenceMatch{Trap: *t, Kind: kind, SHA256: sum}
	}
	if t, use := r.matchExternalValue(ctx, presented, "", r.now()); use != nil {
		return &InferenceMatch{Trap: *t, Kind: use.Kind, SHA256: sum, external: use}
	}
	var found *InferenceKey
	for i := range r.inferenceKeys {
		if hmac.Equal([]byte(strings.ToLower(r.inferenceKeys[i].SHA256)), []byte(sum)) {
			found = &r.inferenceKeys[i]
		}
	}
	if found == nil {
		return nil
	}
	// The key list carries no host names, so alerts name the trap ID.
	m := &InferenceMatch{
		Trap:   core.IssuedTrap{ID: found.TrapID, PluginID: PluginIDFakeEnv, Tier: found.Tier, Host: found.TrapID, Active: true},
		Kind:   found.Kind,
		SHA256: sum,
	}
	if found.Tier == core.TrapTierExternal {
		m.Trap.PluginID = PluginIDProxyRoute
		m.external = &externalUse{Kind: found.Kind}
	}
	return m
}

// PresentedCredential returns the API key or bearer token presented by req, or "".
func PresentedCredential(req *http.Request) string {
	return extractPresentedCredential(req)
}

// InferenceUse is one request to the decoy inference service, for the trap event path. It carries no
// request content.
type InferenceUse struct {
	Match          *InferenceMatch // nil for a request without an issued key
	Stage          string          // core.InferenceStageProbe, core.InferenceStageCall or core.InferenceStageUsed
	SourceIP       string
	SourceVerified bool
	UserAgent      string
	Headers        http.Header
	RoutePath      string
	Summary        string
}

// RecordInferenceUse sends u through the trap pipeline: an internal decoy key is an INTRUSION, a per-source
// key is an external value use, and a request without an issued key is external recon. Keys of inactive
// traps are not recorded.
func (r *Receiver) RecordInferenceUse(ctx context.Context, u InferenceUse) {
	if u.Match != nil && !u.Match.Trap.Active {
		return
	}
	now := r.now()
	headers := flattenHTTPHeaders(u.Headers)
	ev := &core.TrapTriggerEvent{
		Tier:           core.TrapTierExternal,
		SourceIP:       nonEmptyOrUnknown(core.SanitizeUntrustedText(u.SourceIP, 64)),
		SourceVerified: u.SourceVerified,
		ASN:            "Unknown",
		Country:        "Unknown",
		UserAgent:      nonEmptyOrUnknown(core.SanitizeUntrustedText(u.UserAgent, 256)),
		RoutePath:      core.SanitizeUntrustedText(u.RoutePath, 256),
		RequestSummary: core.SanitizeUntrustedText(defangAnyEmbeddedURLs(u.Summary), 256),
		Headers:        sanitizeHeaderMap(headers),
		TriggeredAt:    now,
	}
	// A secret scanner checks a key and sends no prompt, so a scanner name does not hide a prompt.
	ev.PublicScanner = u.Stage != core.InferenceStageUsed && IsPublicSecretScanner(u.UserAgent, "", headers)
	ec := eventContext{inference: u.Stage}
	var trap *core.IssuedTrap
	if u.Match != nil {
		t := u.Match.Trap
		trap = &t
		ev.TokenID = t.TokenID
		ev.CredentialUsed = fmt.Sprintf("%s (sha256:%s)", u.Match.Kind, u.Match.SHA256[:16])
		ec.valueKind, ec.external = u.Match.Kind, u.Match.external
	}
	ev.Kind = classifyEventKind(ev.Tier, false, ev.PublicScanner)
	ev.ID = newEventID(ev.TokenID, ev.SourceIP, now)

	recCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	r.routeEvent(recCtx, trap, ev, now, ec)
}

// inferenceRequestKey is the context key of the request details passed to an attached inference handler.
type inferenceRequestKey struct{}

// InferenceRequest carries what the receiver resolved for a request it hands to the inference handler.
type InferenceRequest struct {
	Match          *InferenceMatch
	SourceIP       string
	SourceVerified bool
}

// InferenceRequestFrom returns the details set by the receiver, or nil for a request that reached the
// inference service directly.
func InferenceRequestFrom(ctx context.Context) *InferenceRequest {
	ir, _ := ctx.Value(inferenceRequestKey{}).(*InferenceRequest)
	return ir
}

// AttachInference lets h answer callback requests under /relay/<kind>/<token>/v1/ that carry an active LLM
// decoy key, so decoys planted with the callback URL are answered too. Call it before the receiver serves.
func (r *Receiver) AttachInference(h http.Handler) {
	r.inference = h
}

// serveInference hands req to the attached inference handler. It returns false, leaving req untouched, when
// no handler is attached or the request is not an API call with an active LLM decoy key.
func (r *Receiver) serveInference(w http.ResponseWriter, req *http.Request) bool {
	if r.inference == nil {
		return false
	}
	rest, ok := CutCallbackPath(req.URL.Path)
	if !ok {
		return false
	}
	parts := strings.SplitN(rest, "/", 3)
	if len(parts) != 3 || (parts[2] != "v1" && !strings.HasPrefix(parts[2], "v1/")) {
		return false
	}
	if req.Header.Get("X-Kyuu-Self-Test") != "" || req.URL.Query().Get("kyuu_selftest") != "" ||
		req.Header.Get("X-Kyuu-Signature") != "" {
		return false
	}
	match := r.MatchInferenceKey(req.Context(), extractPresentedCredential(req))
	if !match.Answerable() {
		return false
	}
	inner := req.Clone(context.WithValue(req.Context(), inferenceRequestKey{}, &InferenceRequest{
		Match:          match,
		SourceIP:       extractClientIP(req, r.cfg.TrustForwardedHeaders),
		SourceVerified: !r.cfg.TrustForwardedHeaders,
	}))
	inner.URL.Path = "/" + parts[2]
	inner.URL.RawPath = ""
	w.Header().Del("Cache-Control")
	r.inference.ServeHTTP(w, inner)
	return true
}
