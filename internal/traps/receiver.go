package traps

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

const (
	// DefaultMaxClockSkew bounds replay windows for HMAC-authenticated callbacks.
	DefaultMaxClockSkew = 5 * time.Minute
	// maxCallbackBodyBytes caps untrusted HTTP request payloads read by Receiver.
	maxCallbackBodyBytes = 64 * 1024
)

var (
	// ErrInvalidSignature is returned when HMAC-SHA256 verification fails or is missing.
	ErrInvalidSignature = errors.New("traps: invalid or missing HMAC-SHA256 signature")
	// ErrExpiredTimestamp is returned when X-Kyuu-Timestamp falls outside MaxClockSkew.
	ErrExpiredTimestamp = errors.New("traps: callback timestamp outside allowed clock skew")
)

// DefaultResponseChecklist returns the canonical 4-step response action list for internal intrusions.
func DefaultResponseChecklist() []string {
	return []string{
		"Isolate host",
		"Block source",
		"Rotate credentials",
		"Review logins",
	}
}

// SignWorkerPayload computes the `sha256=<hex>` HMAC-SHA256 signature matching `workers/cloudflare-canary/worker.js`
// over `<timestampSec>.<rawBody>`.
func SignWorkerPayload(secret []byte, timestampSec string, rawBody []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(timestampSec))
	mac.Write([]byte("."))
	mac.Write(rawBody)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifyWorkerSignature validates `X-Kyuu-Timestamp` and `X-Kyuu-Signature` in constant time against `<timestampSec>.<rawBody>`.
func VerifyWorkerSignature(secret []byte, timestampSec string, rawBody []byte, sigHeader string, now time.Time, maxSkew time.Duration) error {
	if len(secret) == 0 {
		return errors.New("traps: empty HMAC secret")
	}
	tsTrimmed := strings.TrimSpace(timestampSec)
	if tsTrimmed == "" {
		return ErrInvalidSignature
	}
	unixSec, err := strconv.ParseInt(tsTrimmed, 10, 64)
	if err != nil {
		return ErrInvalidSignature
	}
	if maxSkew <= 0 {
		maxSkew = DefaultMaxClockSkew
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	delta := now.UTC().Sub(time.Unix(unixSec, 0).UTC())
	if delta < 0 {
		delta = -delta
	}
	if delta > maxSkew {
		return ErrExpiredTimestamp
	}

	gotHex := strings.TrimSpace(sigHeader)
	gotHex = strings.TrimPrefix(gotHex, "sha256=")
	gotBytes, err := hex.DecodeString(gotHex)
	if err != nil || len(gotBytes) != sha256.Size {
		return ErrInvalidSignature
	}

	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(tsTrimmed))
	mac.Write([]byte("."))
	mac.Write(rawBody)
	expectedBytes := mac.Sum(nil)
	if !hmac.Equal(gotBytes, expectedBytes) {
		return ErrInvalidSignature
	}
	return nil
}

// SignSelfTest signs an end-to-end `kyuu trap test` probe over `<timestampSec>.selftest.<tokenID>`.
func SignSelfTest(secret []byte, timestampSec, tokenID string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(timestampSec))
	mac.Write([]byte(".selftest."))
	mac.Write([]byte(tokenID))
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifySelfTestSignature validates an authenticated direct `kyuu trap test` probe in constant time.
func VerifySelfTestSignature(secret []byte, timestampSec, tokenID, sigHeader string, now time.Time, maxSkew time.Duration) error {
	if len(secret) == 0 {
		return errors.New("traps: empty HMAC secret")
	}
	tsTrimmed := strings.TrimSpace(timestampSec)
	if tsTrimmed == "" || strings.TrimSpace(tokenID) == "" {
		return ErrInvalidSignature
	}
	unixSec, err := strconv.ParseInt(tsTrimmed, 10, 64)
	if err != nil {
		return ErrInvalidSignature
	}
	if maxSkew <= 0 {
		maxSkew = DefaultMaxClockSkew
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	delta := now.UTC().Sub(time.Unix(unixSec, 0).UTC())
	if delta < 0 {
		delta = -delta
	}
	if delta > maxSkew {
		return ErrExpiredTimestamp
	}

	gotHex := strings.TrimPrefix(strings.TrimSpace(sigHeader), "sha256=")
	gotBytes, err := hex.DecodeString(gotHex)
	if err != nil || len(gotBytes) != sha256.Size {
		return ErrInvalidSignature
	}

	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(tsTrimmed))
	mac.Write([]byte(".selftest."))
	mac.Write([]byte(tokenID))
	if !hmac.Equal(gotBytes, mac.Sum(nil)) {
		return ErrInvalidSignature
	}
	return nil
}

// IsPublicSecretScanner identifies public secret-scanning and token-validation services
// (such as GitHub Secret Scanning, GitGuardian, TruffleHog) so leaked decoys classify as
// TrapEventPublicLeak rather than false host intrusions.
func IsPublicSecretScanner(userAgent, asn string, headers map[string]string) bool {
	lowerUA := strings.ToLower(strings.TrimSpace(userAgent))
	scannerTokens := []string{
		"github-secret-scanning",
		"githubsecretscanning",
		"gitguardian",
		"ggshield",
		"trufflehog",
		"trufflesecurity",
		"gitleaks",
		"gitlab-secret-detection",
		"semgrep-secrets",
		"aikido-secret",
	}
	for _, tok := range scannerTokens {
		if strings.Contains(lowerUA, tok) {
			return true
		}
	}

	// GitHub Secret Scanning partner verification & GitGuardian / TruffleHog probe headers.
	for k := range headers {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "github-public-key-identifier" ||
			lk == "github-public-key-signature" ||
			strings.HasPrefix(lk, "x-gitguardian") ||
			strings.HasPrefix(lk, "x-trufflehog") {
			return true
		}
	}

	lowerASN := strings.ToLower(strings.TrimSpace(asn))
	scannerASNOrgs := []string{
		"gitguardian",
		"truffle security",
		"trufflesecurity",
		"github secret scanning",
	}
	for _, org := range scannerASNOrgs {
		if strings.Contains(lowerASN, org) {
			return true
		}
	}
	if (strings.Contains(lowerASN, "as36459") || strings.Contains(lowerASN, "github")) &&
		(strings.Contains(lowerUA, "github-hookshot") || strings.Contains(lowerUA, "github")) {
		return true
	}
	return false
}

// BuildDeterministicIntelBrief formats a sanitized, defanged 5-line Attacker Intel Brief.
func BuildDeterministicIntelBrief(trap core.IssuedTrap, ev core.TrapTriggerEvent) string {
	network := SourceNetwork(ev.SourceIP)
	networks := 0
	if network != "" {
		networks = 1
	}
	return buildIntelBrief(trap, ev, useIntel{UseNetwork: network, Networks: networks})
}

// BuildIntrusionAlert constructs an immediate high-confidence internal intrusion alert with all decoy URLs defanged
// and restrained factual copy containing zero exclamation marks.
func BuildIntrusionAlert(trap core.IssuedTrap, ev core.TrapTriggerEvent) core.IntrusionAlert {
	network := SourceNetwork(ev.SourceIP)
	networks := 0
	if network != "" {
		networks = 1
	}
	return buildIntrusionAlert(trap, ev, useIntel{UseNetwork: network, Networks: networks})
}

func buildIntrusionAlert(trap core.IssuedTrap, ev core.TrapTriggerEvent, intel useIntel) core.IntrusionAlert {
	now := ev.TriggeredAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ev.TriggeredAt = now

	host := sanitizeCopyText(firstNonEmpty(trap.Host, ev.Host, trap.TargetID, "Unknown"))
	if len(host) > 48 {
		host = host[:48]
	}

	safeTrap := trap
	defanged := core.DefangURL(firstNonEmpty(trap.CallbackURL, trap.DefangedURL))
	safeTrap.DefangedURL = defanged
	// Defang CallbackURL on the outbound alert copy too so no downstream notifier can ever emit a live decoy link.
	safeTrap.CallbackURL = defanged
	safeTrap.Metadata = defangMetadataMap(trap.Metadata)

	safeEv := ev
	safeEv.Host = host
	safeEv.SourceIP = nonEmptyOrUnknown(core.SanitizeUntrustedText(ev.SourceIP, 64))
	safeEv.ASN = nonEmptyOrUnknown(core.SanitizeUntrustedText(ev.ASN, 128))
	safeEv.Country = nonEmptyOrUnknown(core.SanitizeUntrustedText(ev.Country, 32))
	safeEv.UserAgent = nonEmptyOrUnknown(core.SanitizeUntrustedText(ev.UserAgent, 256))
	safeEv.CredentialUsed = core.SanitizeUntrustedText(ev.CredentialUsed, 128)
	safeEv.RoutePath = core.SanitizeUntrustedText(ev.RoutePath, 256)
	safeEv.RequestSummary = core.SanitizeUntrustedText(defangAnyEmbeddedURLs(ev.RequestSummary), 256)

	alertID := "alert_" + core.ComputeFingerprint(safeTrap.ID, safeEv.ID, now.Format(time.RFC3339Nano))[:16]
	title := fmt.Sprintf("Decoy used · %s", host)
	checklist := DefaultResponseChecklist()
	if safeEv.Headers[core.LoginFromServerHeader] != "" { // nobody should block a server of their own
		checklist = slices.DeleteFunc(checklist, func(step string) bool { return step == "Block source" })
	}

	return core.IntrusionAlert{
		ID:                alertID,
		Severity:          core.RiskIntrusion,
		Title:             title,
		Trap:              safeTrap,
		Event:             safeEv,
		IntelBrief:        buildIntelBrief(safeTrap, safeEv, intel),
		ResponseChecklist: checklist,
		CreatedAt:         now,
	}
}

func sanitizeCopyText(s string) string {
	return strings.ReplaceAll(s, "!", ".")
}

// ReceiverConfig configures the passive HTTP canary callback Receiver.
type ReceiverConfig struct {
	Store                 *store.Store
	Registry              *core.Registry
	Notifiers             []core.Notifier
	MinimalDetail         bool
	HMACSecret            []byte
	WebhookAuthToken      string // optional shared token for self-hosted Thinkst/CloudTrail webhooks
	MaxClockSkew          time.Duration
	TrustForwardedHeaders bool
	RequireWorkerHMACOnly bool
	Now                   func() time.Time
	OnEvent               func(core.TrapTriggerEvent)
	OnIntrusion           func(core.IntrusionAlert)
	// Explain gets an alert before the Notifiers do, in the background, and returns what they get.
	Explain func(context.Context, core.IntrusionAlert) core.IntrusionAlert
	// OnNotSent hears of the first error of each Notifier about an alert.
	OnNotSent func(error)
	// Handled reports whether the owner has dealt with an intrusion since. SendUnsent then leaves it out.
	Handled func(core.IntrusionAlert) bool
	// InferenceBaseURL replaces the callback URL as the base URL of per-source LLM keys (without /v1).
	InferenceBaseURL string
}

// Receiver implements an `http.Handler` accepting signed Cloudflare Worker webhooks,
// direct HTTP/Bearer/Basic canary hits, Thinkst Canarytokens (DNS & AWS), and CloudTrail webhooks.
type Receiver struct {
	cfg      ReceiverConfig
	registry *core.Registry

	mu               sync.RWMutex
	activeIntrusions []core.IntrusionAlert

	readersMu sync.Mutex
	readers   map[string]readerCacheEntry // per-source reader networks by trap ID

	inference     http.Handler   // decoy inference service, nil when it does not run in this process
	inferenceKeys []InferenceKey // keys imported on a host without the trap store

	unstoredMu sync.Mutex
	unstored   []core.TrapTriggerEvent // the store was busy or its disk full

	repeats repeats
	alerts  alertSender
}

// NewReceiver creates a passive canary callback Receiver with all two-tier guardrails active.
func NewReceiver(cfg ReceiverConfig) (*Receiver, error) {
	reg := cfg.Registry
	if reg == nil {
		reg = core.NewRegistry()
		if err := RegisterAll(reg); err != nil {
			return nil, err
		}
	}
	if cfg.MaxClockSkew <= 0 {
		cfg.MaxClockSkew = DefaultMaxClockSkew
	}
	return &Receiver{
		cfg:      cfg,
		registry: reg,
		alerts:   alertSender{ending: make(chan struct{}), over: make(chan struct{}), retries: alertRetries},
	}, nil
}

// ActiveIntrusions returns a snapshot of immediate internal IntrusionAlerts recorded by this Receiver.
func (r *Receiver) ActiveIntrusions() []core.IntrusionAlert {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]core.IntrusionAlert, len(r.activeIntrusions))
	copy(out, r.activeIntrusions)
	return out
}

func (r *Receiver) now() time.Time {
	if r.cfg.Now != nil {
		return r.cfg.Now().UTC()
	}
	return time.Now().UTC()
}

// ServeHTTP handles incoming canary callbacks with strict HMAC verification, false-positive filtering,
// and two-tier routing (immediate INTRUSION alert for internal traps vs passive storage for external recon).
func (r *Receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	if req.URL.Path == "/_kyuu/healthz" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
		return
	}
	if r.serveInference(w, req) {
		return
	}

	limited := io.LimitReader(req.Body, maxCallbackBodyBytes)
	rawBody, err := io.ReadAll(limited)
	if err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	// The store may answer late, and whoever touched the decoy may have hung up by then.
	req = req.WithContext(context.WithoutCancel(req.Context()))
	headers := flattenHTTPHeaders(req.Header)
	now := r.now()

	sigHeader := req.Header.Get("X-Kyuu-Signature")
	tsHeader := req.Header.Get("X-Kyuu-Timestamp")
	isWorkerPayload := isWorkerWebhookJSON(rawBody)
	isSignedWorkerAttempt := sigHeader != "" ||
		strings.HasPrefix(strings.ToLower(req.Header.Get("User-Agent")), "kyuu-cloudflare-canary/") ||
		isWorkerPayload

	workerHMACFailed := false
	if r.cfg.RequireWorkerHMACOnly || isSignedWorkerAttempt {
		workerVerified := false
		if len(r.cfg.HMACSecret) > 0 {
			if err := VerifyWorkerSignature(r.cfg.HMACSecret, tsHeader, rawBody, sigHeader, now, r.cfg.MaxClockSkew); err == nil {
				workerVerified = true
			}
		} else if !r.cfg.RequireWorkerHMACOnly && sigHeader == "" && isWorkerPayload {
			workerVerified = true
		}

		if workerVerified {
			ev, err := parseWorkerWebhookPayload(core.TrapTierExternal, rawBody, headers)
			if err != nil {
				http.Error(w, "Bad Request", http.StatusBadRequest)
				return
			}
			ev.SourceVerified = true
			var rawCredSHA, rawCredPrefix string
			var raw wpCredProbe
			if json.Unmarshal(rawBody, &raw) == nil && raw.CredentialUsed != nil {
				rawCredSHA = raw.CredentialUsed.SHA256
				rawCredPrefix = raw.CredentialUsed.Prefix
			}
			if tok, _, found := strings.Cut(ev.TokenID, "/"); found && tok != "" && !strings.HasPrefix(ev.TokenID, "route:") {
				ev.TokenID = tok // /relay/<kind>/<token>/v1/... API paths
			}
			matchedTrap, active, credKind := r.resolveIssuedTrapKind(req.Context(), ev.TokenID, rawCredSHA)
			ec := eventContext{valueKind: credKind}
			if credKind == "" && rawCredSHA != "" && (matchedTrap == nil || perSourceEnabled(matchedTrap)) {
				if extTrap, use := r.matchExternalValue(req.Context(), rawCredPrefix, rawCredSHA, now); use != nil {
					matchedTrap, active = extTrap, extTrap.Active
					ec = eventContext{valueKind: use.Kind, external: use}
				}
			}
			if !active {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusAccepted)
				_, _ = w.Write([]byte(`{"status":"ignored_inactive"}`))
				return
			}
			r.routeEvent(req.Context(), matchedTrap, ev, now, ec)

			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":   "accepted",
				"event_id": ev.ID,
				"kind":     ev.Kind,
			})
			return
		}

		if r.cfg.RequireWorkerHMACOnly {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		// In direct_serve mode (!RequireWorkerHMACOnly), fall through so an attacker cannot evade
		// direct decoy detection by attaching a fake X-Kyuu-Signature or kyuu-cloudflare-canary User-Agent.
		workerHMACFailed = true
	}

	// Check for Thinkst Canarytokens (DNS & AWS) or AWS EventBridge CloudTrail webhook payloads.
	if req.Method == http.MethodPost && len(rawBody) > 0 {
		if ev, ok, pErr := r.tryParseExternalAdapterWebhook(req, rawBody, headers); ok || pErr != nil {
			if pErr != nil {
				status := http.StatusBadRequest
				if errors.Is(pErr, ErrInvalidSignature) {
					status = http.StatusUnauthorized
				}
				http.Error(w, http.StatusText(status), status)
				return
			}
			// Prefer a payload token only when it names a trap KYUU actually issued: CloudTrail
			// destinations can be shared across canaries. Otherwise fall back to the provisioned
			// endpoint's path token, since Thinkst may report a distinct external canary ID or an
			// unregistered stale token embedded in operator-managed memo text.
			if pathTok := extractTokenFromPath(req.URL.Path); pathTok != "" {
				if payloadTrap, _ := r.resolveIssuedTrap(req.Context(), ev.TokenID, ""); payloadTrap == nil {
					ev.TokenID = pathTok
				}
			}
			matchedTrap, active := r.resolveIssuedTrap(req.Context(), ev.TokenID, "")
			if !active {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			r.finalizeAndRouteEvent(req.Context(), matchedTrap, ev, now)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":   "accepted",
				"event_id": ev.ID,
				"kind":     ev.Kind,
			})
			return
		}
	}

	// Direct HTTP / Bearer / Basic / X-API-Key canary request (`kyuu serve` public endpoint mode).
	ev, rawCred, rawCredSHA, selfTestAuthed := r.parseDirectCanaryHTTPRequest(req, rawBody, headers, now)
	if workerHMACFailed && (isWorkerPayload || req.URL.Path == "/api/v1/traps/callback" || req.URL.Path == "/_kyuu/webhook") &&
		ev.TokenID == "" && rawCredSHA == "" &&
		strings.TrimSpace(req.Header.Get("X-Kyuu-Decoy-Route")) == "" &&
		strings.TrimSpace(req.URL.Query().Get("route")) == "" {
		// Unauthenticated / tampered Worker webhook sent to the webhook callback path (not a direct decoy hit).
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	matchedTrap, active, credKind := r.resolveIssuedTrapKind(req.Context(), ev.TokenID, rawCredSHA)
	ec := eventContext{valueKind: credKind}
	if credKind == "" && rawCred != "" && (matchedTrap == nil || perSourceEnabled(matchedTrap)) {
		if extTrap, use := r.matchExternalValue(req.Context(), rawCred, "", now); use != nil {
			matchedTrap, active = extTrap, extTrap.Active
			ec = eventContext{valueKind: use.Kind, external: use}
		}
	}
	if !active {
		writeInertDirectDecoyResponse(w, ev.Tier == core.TrapTierInternal || ec.external != nil)
		return
	}

	// Per-source values: a route read through the decoy proxy is answered with values derived from the reader's network.
	var served *servedDecoy
	if ec.external == nil && !selfTestAuthed && credKind == "" {
		if readerIP, ok := r.perSourceReaderIP(req, matchedTrap); ok {
			if served = r.renderPerSourceRead(matchedTrap, ev.RoutePath, readerIP); served != nil {
				ev.SourceIP = core.SanitizeUntrustedText(readerIP, 64)
				ev.SourceVerified = true
				ec.served = true
			}
		}
	}
	r.routeEvent(req.Context(), matchedTrap, ev, now, ec)
	if served != nil {
		r.forgetReaders(matchedTrap.ID)
	}

	if selfTestAuthed && ev.Kind == core.TrapEventSelfTest {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Kyuu-Self-Test-Ack", "1")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":        true,
			"self_test": true,
			"event_id":  ev.ID,
			"token_id":  ev.TokenID,
		})
		return
	}

	if served != nil {
		w.Header().Set("Content-Type", served.ContentType)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(served.Body)
		return
	}
	if ec.external != nil && ec.external.Kind == valueKindBackup {
		// Decoy depth: the backup link answers with an archive holding a second per-source value.
		if archive := r.renderArchiveDownload(matchedTrap, ec.external); archive != nil {
			w.Header().Set("Content-Type", archive.ContentType)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(archive.Body)
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<Error><Code>AccessDenied</Code><Message>Request has expired</Message></Error>`))
		return
	}

	// Return inert, realistic decoy responses without revealing canary status (matching worker.js).
	writeInertDirectDecoyResponse(w, ev.Tier == core.TrapTierInternal || ec.external != nil)
}

func writeInertDirectDecoyResponse(w http.ResponseWriter, internal bool) {
	if internal {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_token","message":"Authentication token expired or revoked."}`))
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("Not Found\n"))
}

type wpCredProbe struct {
	CredentialUsed *struct {
		Prefix string `json:"prefix"`
		SHA256 string `json:"sha256"`
	} `json:"credential_used"`
}

func (r *Receiver) tryParseExternalAdapterWebhook(req *http.Request, rawBody []byte, headers map[string]string) (*core.TrapTriggerEvent, bool, error) {
	ev, isThinkst, err := parseThinkstWebhookPayload(rawBody, headers)
	if !isThinkst && err == nil {
		ev, isThinkst, err = parseCloudTrailEventPayload(rawBody, headers)
	}
	if !isThinkst && err == nil {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, err
	}

	if expectedTok := strings.TrimSpace(r.cfg.WebhookAuthToken); expectedTok != "" {
		gotTok := firstNonEmpty(
			req.Header.Get("X-Kyuu-Webhook-Token"),
			strings.TrimSpace(strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")),
			req.URL.Query().Get("webhook_token"),
		)
		if !hmac.Equal([]byte(gotTok), []byte(expectedTok)) {
			return nil, true, ErrInvalidSignature
		}
	} else {
		ev.SourceVerified = false
	}
	return ev, true, nil
}

func (r *Receiver) parseDirectCanaryHTTPRequest(req *http.Request, rawBody []byte, headers map[string]string, now time.Time) (*core.TrapTriggerEvent, string, string, bool) {
	tier := core.TrapTierExternal
	var tokenID string
	routePath := req.URL.Path

	rest, isCallback := CutCallbackPath(req.URL.Path)
	kind, after, _ := strings.Cut(rest, "/")
	if isCallback {
		tokenID, _, _ = strings.Cut(after, "/")
		switch kind {
		case "internal", "doc", "aws", "thinkst":
			tier = core.TrapTierInternal
		case "external":
			tier = core.TrapTierExternal
		}
	}

	if hdrTok := strings.TrimSpace(req.Header.Get("X-Kyuu-Token-ID")); tokenID == "" && hdrTok != "" {
		tokenID = hdrTok
	}

	rawCred := extractPresentedCredential(req)
	var rawCredSHA string
	var credSummary string
	if rawCred != "" {
		rawCredSHA = sha256HexString(rawCred)
		if strings.HasPrefix(rawCred, "kyuu_decoy_") || strings.HasPrefix(rawCred, "svc_live_") || strings.HasPrefix(rawCred, "ops_") {
			tier = core.TrapTierInternal
		}
		if tokenID == "" {
			tokenID = extractEmbeddedTokenID(rawCred)
		}
		prefix := rawCred[:minInt(len(rawCred), 16)]
		credSummary = fmt.Sprintf("%s... (sha256:%s)", prefix, rawCredSHA[:16])
	}

	if explicitRoute := strings.TrimSpace(req.Header.Get("X-Kyuu-Decoy-Route")); explicitRoute != "" {
		routePath = explicitRoute
	} else if qRoute := strings.TrimSpace(req.URL.Query().Get("route")); qRoute != "" {
		routePath = qRoute
	} else if replaced := strings.TrimSpace(req.Header.Get("X-Replaced-Path")); replaced != "" && isCallback && kind == "external" {
		// Traefik replacePathRegex keeps the original decoy route in X-Replaced-Path.
		routePath = replaced
	}

	// Self-test flag MUST be HMAC-authenticated whenever HMACSecret is configured so external
	// attackers cannot suppress INTRUSION alerts by sending `X-Kyuu-Self-Test: 1`.
	wantsSelfTest := req.Header.Get("X-Kyuu-Self-Test") == "1" || req.URL.Query().Get("kyuu_selftest") == "1"
	selfTestVerified := false
	if wantsSelfTest {
		if len(r.cfg.HMACSecret) > 0 {
			selfSig := req.Header.Get("X-Kyuu-Self-Test-Signature")
			ts := req.Header.Get("X-Kyuu-Timestamp")
			if VerifySelfTestSignature(r.cfg.HMACSecret, ts, tokenID, selfSig, now, r.cfg.MaxClockSkew) == nil {
				selfTestVerified = true
			}
		} else {
			selfTestVerified = true
		}
	}

	srcIP := extractClientIP(req, r.cfg.TrustForwardedHeaders)
	ua := req.Header.Get("User-Agent")
	pubScanner := !selfTestVerified && IsPublicSecretScanner(ua, "", headers)

	reqSummary := fmt.Sprintf("%s %s", req.Method, routePath)
	if len(rawBody) > 0 && req.Method != http.MethodGet && req.Method != http.MethodHead {
		preview := string(rawBody[:minInt(len(rawBody), 160)])
		reqSummary += fmt.Sprintf(" (%dB) %s", len(rawBody), preview)
	}

	ev := &core.TrapTriggerEvent{
		TokenID:        core.SanitizeUntrustedText(tokenID, 96),
		Tier:           tier,
		SourceIP:       nonEmptyOrUnknown(core.SanitizeUntrustedText(srcIP, 64)),
		SourceVerified: !r.cfg.TrustForwardedHeaders,
		ASN:            "Unknown",
		Country:        "Unknown",
		UserAgent:      nonEmptyOrUnknown(core.SanitizeUntrustedText(ua, 256)),
		CredentialUsed: core.SanitizeUntrustedText(credSummary, 128),
		RoutePath:      core.SanitizeUntrustedText(routePath, 256),
		RequestSummary: core.SanitizeUntrustedText(defangAnyEmbeddedURLs(reqSummary), 256),
		SelfTest:       selfTestVerified,
		PublicScanner:  pubScanner,
		Headers:        sanitizeHeaderMap(headers),
		TriggeredAt:    now,
	}
	ev.Kind = classifyEventKind(ev.Tier, ev.SelfTest, ev.PublicScanner)
	ev.ID = newEventID(ev.TokenID, ev.SourceIP, now)
	return ev, rawCred, rawCredSHA, selfTestVerified
}

func (r *Receiver) resolveIssuedTrap(ctx context.Context, tokenID, credSHA string) (*core.IssuedTrap, bool) {
	t, active, _ := r.resolveIssuedTrapKind(ctx, tokenID, credSHA)
	return t, active
}

// resolveIssuedTrapKind resolves the trap by token, stored credential hash, or decoy route, and reports
// which value kind a matching credential hash belongs to.
func (r *Receiver) resolveIssuedTrapKind(ctx context.Context, tokenID, credSHA string) (*core.IssuedTrap, bool, string) {
	if r.cfg.Store == nil {
		return nil, false, ""
	}
	trimmedTok := strings.TrimSpace(tokenID)
	if trimmedTok != "" {
		if t, err := r.cfg.Store.GetTrapByToken(ctx, trimmedTok); err == nil && t != nil {
			return t, t.Active, metadataCredentialKind(t.Metadata, credSHA)
		}
	}
	if strings.TrimSpace(credSHA) != "" {
		if traps, err := r.cfg.Store.ListTraps(ctx, "", false); err == nil {
			for i := range traps {
				if kind := metadataCredentialKind(traps[i].Metadata, credSHA); kind != "" {
					return &traps[i], traps[i].Active, kind
				}
			}
		}
	}
	if strings.HasPrefix(trimmedTok, "route:") {
		route := strings.TrimPrefix(trimmedTok, "route:")
		if traps, err := r.cfg.Store.ListTraps(ctx, core.TrapTierExternal, true); err == nil {
			for i := range traps {
				for _, candidate := range strings.Split(traps[i].Metadata["routes"], ",") {
					if strings.TrimSpace(candidate) == route {
						return &traps[i], traps[i].Active, ""
					}
				}
			}
		}
	}
	return nil, false, ""
}

func (r *Receiver) finalizeAndRouteEvent(ctx context.Context, matchedTrap *core.IssuedTrap, ev *core.TrapTriggerEvent, now time.Time) {
	r.routeEvent(ctx, matchedTrap, ev, now, eventContext{})
}

// routeEvent records ev and applies strict two-tier routing. A matched per-source external value use
// is recorded as TrapEventExternalValueUsed (RECON digest intel), never as an intrusion.
func (r *Receiver) routeEvent(ctx context.Context, matchedTrap *core.IssuedTrap, ev *core.TrapTriggerEvent, now time.Time, ec eventContext) {
	ctx = context.WithoutCancel(ctx) // whoever touched the decoy may hang up
	if ev.TriggeredAt.IsZero() {
		ev.TriggeredAt = now
	}
	if matchedTrap != nil {
		ev.TrapID = matchedTrap.ID
		if ev.TokenID == "" || strings.HasPrefix(ev.TokenID, "route:") {
			ev.TokenID = matchedTrap.TokenID
		}
		// Stored IssuedTrap tier is authoritative over untrusted request path guesses.
		ev.Tier = matchedTrap.Tier
		if ev.Host == "" {
			ev.Host = firstNonEmpty(matchedTrap.Host, matchedTrap.TargetID)
		}
		if ev.RoutePath == "" && matchedTrap.Tier == core.TrapTierExternal {
			ev.RoutePath = matchedTrap.Location
		}
	}
	ev.Kind = classifyEventKind(ev.Tier, ev.SelfTest, ev.PublicScanner)
	ev.Headers = stripIntelHeaders(ev.Headers)
	if ec.served && ev.Tier == core.TrapTierExternal {
		if ev.Headers == nil {
			ev.Headers = make(map[string]string, 1)
		}
		ev.Headers[intelServed] = "per_source"
	}
	if ec.external != nil && ev.Tier == core.TrapTierExternal {
		if ev.Kind == core.TrapEventRecon {
			ev.Kind = core.TrapEventExternalValueUsed
		}
		if route := strings.TrimSpace(ec.external.Route); route != "" {
			ev.RoutePath = core.SanitizeUntrustedText(route, 256)
		}
		ev.Headers = withExternalUseHeaders(ev.Headers, ec.external, ev.SourceIP)
	}
	if ec.inference != "" {
		if ev.Headers == nil {
			ev.Headers = make(map[string]string, 1)
		}
		ev.Headers[core.InferenceEventHeader] = ec.inference
	}
	if ec.login != nil {
		ev.Headers = map[string]string{core.LoginSeenOnHeader: ec.login.SeenOn, core.LoginNoticedHeader: now.UTC().Format(time.RFC3339Nano)}
		if ec.login.FromServer != "" {
			ev.Headers[core.LoginFromServerHeader] = ec.login.FromServer
		}
	}

	if !r.repeats.keep(*ev) {
		return
	}
	if r.cfg.Store != nil {
		r.record(ctx, *ev)
	}
	if r.cfg.OnEvent != nil {
		r.cfg.OnEvent(*ev)
	}

	// STRICT TWO-TIER ROUTING:
	// Only internal traps that are NOT self-tests and NOT public secret-scanner verifications fire IntrusionAlerts.
	// External traps (TrapTierExternal -> TrapEventRecon) NEVER fire IntrusionAlerts.
	if ev.Tier != core.TrapTierInternal || ev.Kind != core.TrapEventIntrusion {
		return
	}

	var trapForAlert core.IssuedTrap
	if matchedTrap != nil {
		trapForAlert = *matchedTrap
	} else {
		trapForAlert = core.IssuedTrap{
			ID:       firstNonEmpty(ev.TrapID, "unregistered:"+ev.TokenID),
			TokenID:  ev.TokenID,
			PluginID: PluginIDFakeEnv,
			Tier:     core.TrapTierInternal,
			Host:     firstNonEmpty(ev.Host, "Unknown"),
			Location: firstNonEmpty(ev.RoutePath, "Unknown"),
			Active:   true,
		}
	}

	alert := buildIntrusionAlert(trapForAlert, *ev, r.collectUseIntel(ctx, trapForAlert, *ev, ec))
	r.mu.Lock()
	if len(r.activeIntrusions) == intrusionsKept {
		r.activeIntrusions = r.activeIntrusions[1:]
	}
	r.activeIntrusions = append(r.activeIntrusions, alert)
	r.mu.Unlock()

	if r.cfg.OnIntrusion != nil {
		r.cfg.OnIntrusion(alert)
	}

	if (len(r.cfg.Notifiers) > 0 || r.cfg.Explain != nil) && r.repeats.alert(*ev) {
		r.tell(ctx, alert)
	}
}

const (
	unstoredMax = 1000

	intrusionsKept = 100
	unstoredRetry  = 2 * time.Second
)

// record stores ev. While the store takes nothing, because another process writes to it or the disk is full, the event waits
// in memory.
func (r *Receiver) record(ctx context.Context, ev core.TrapTriggerEvent) {
	if err := r.cfg.Store.RecordTrapEvent(ctx, ev); err == nil || !store.Passing(err) {
		return
	}
	r.unstoredMu.Lock()
	defer r.unstoredMu.Unlock()
	if len(r.unstored) == unstoredMax {
		return
	}
	r.unstored = append(r.unstored, ev)
	if len(r.unstored) == 1 {
		go r.storeLate(ctx)
	}
}

func (r *Receiver) storeLate(ctx context.Context) {
	time.Sleep(unstoredRetry)
	for {
		r.unstoredMu.Lock()
		ev := r.unstored[0]
		r.unstoredMu.Unlock()
		if err := r.cfg.Store.RecordTrapEvent(ctx, ev); store.Passing(err) {
			time.Sleep(unstoredRetry)
			continue
		}
		r.unstoredMu.Lock()
		r.unstored = r.unstored[1:]
		done := len(r.unstored) == 0
		r.unstoredMu.Unlock()
		if done {
			return
		}
	}
}

func extractPresentedCredential(req *http.Request) string {
	auth := strings.TrimSpace(req.Header.Get("Authorization"))
	if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	if len(auth) > 6 && strings.EqualFold(auth[:6], "Basic ") {
		if decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(auth[6:])); err == nil {
			user, pass, ok := strings.Cut(string(decoded), ":")
			if ok && strings.TrimSpace(pass) != "" {
				return strings.TrimSpace(pass)
			}
			return strings.TrimSpace(user)
		}
	}
	for _, h := range []string{"X-API-Key", "X-Litellm-Api-Key", "Api-Key"} {
		if apiKey := strings.TrimSpace(req.Header.Get(h)); apiKey != "" {
			return apiKey
		}
	}
	q := req.URL.Query()
	for _, key := range []string{"token", "api_key", "key", "X-Amz-Signature"} {
		if v := strings.TrimSpace(q.Get(key)); v != "" {
			return v
		}
	}
	return ""
}

func extractClientIP(req *http.Request, trustForwarded bool) string {
	if trustForwarded {
		if cfIP := strings.TrimSpace(req.Header.Get("CF-Connecting-IP")); cfIP != "" {
			return cfIP
		}
		if xff := strings.TrimSpace(req.Header.Get("X-Forwarded-For")); xff != "" {
			first, _, _ := strings.Cut(xff, ",")
			if strings.TrimSpace(first) != "" {
				return strings.TrimSpace(first)
			}
		}
		if xrip := strings.TrimSpace(req.Header.Get("X-Real-IP")); xrip != "" {
			return xrip
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(req.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	if strings.TrimSpace(req.RemoteAddr) != "" {
		return strings.TrimSpace(req.RemoteAddr)
	}
	return "Unknown"
}

func flattenHTTPHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, vals := range h {
		if len(vals) > 0 {
			out[k] = vals[0]
		}
	}
	return out
}

// --- End-to-End Self-Test (`kyuu trap test`) ---

// SelfTestResult reports end-to-end callback verification status for `kyuu trap test`.
type SelfTestResult struct {
	TrapID        string        `json:"trap_id"`
	TokenID       string        `json:"token_id"`
	Kind          string        `json:"kind,omitempty"` // value kind probed: empty for HTTP, postgres, or smtp
	DefangedURL   string        `json:"defanged_url"`
	StatusCode    int           `json:"status_code"`
	EventRecorded bool          `json:"event_recorded"`
	EventID       string        `json:"event_id,omitempty"`
	Latency       time.Duration `json:"latency"`
	// NotTested says why DefangedURL was not contacted. The probe then went to a receiver in this process.
	NotTested string `json:"not_tested,omitempty"`
}

// BuildSelfTestRequest constructs an authenticated HTTP self-test probe for `kyuu trap test`.
// Self-test hits verify end-to-end canary callback reception while classifying as TrapEventSelfTest
// so they never fire INTRUSION red alerts or pollute daily ReconDigests.
func BuildSelfTestRequest(ctx context.Context, trap core.IssuedTrap, hmacSecret []byte) (*http.Request, error) {
	return buildSelfTestRequestAt(ctx, trap, hmacSecret, time.Now().UTC())
}

func buildSelfTestRequestAt(ctx context.Context, trap core.IssuedTrap, hmacSecret []byte, now time.Time) (*http.Request, error) {
	rawURL := strings.TrimSpace(trap.CallbackURL)
	if rawURL == "" {
		return nil, errors.New("traps: trap.callback_url is required for self-test")
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("traps: invalid trap.callback_url %q", rawURL)
	}
	q := u.Query()
	q.Set("kyuu_selftest", "1")
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "kyuu-trap-selftest/0.1")
	req.Header.Set("X-Kyuu-Self-Test", "1")
	if trap.ID != "" {
		req.Header.Set("X-Kyuu-Trap-ID", trap.ID)
	}
	if trap.TokenID != "" {
		req.Header.Set("X-Kyuu-Token-ID", trap.TokenID)
	}
	if len(hmacSecret) > 0 {
		if now.IsZero() {
			now = time.Now().UTC()
		}
		tsSec := strconv.FormatInt(now.UTC().Unix(), 10)
		req.Header.Set("X-Kyuu-Timestamp", tsSec)
		req.Header.Set("X-Kyuu-Self-Test-Signature", SignSelfTest(hmacSecret, tsSec, trap.TokenID))
	}
	return req, nil
}

// RunSelfTest executes an authenticated self-test HTTP probe against trap.CallbackURL and confirms
// that a TrapEventSelfTest record was persisted in Store (when st != nil).
func RunSelfTest(ctx context.Context, client *http.Client, st *store.Store, trap core.IssuedTrap, hmacSecret []byte) (SelfTestResult, error) {
	started := time.Now().UTC()
	req, err := buildSelfTestRequestAt(ctx, trap, hmacSecret, started)
	if err != nil {
		return SelfTestResult{}, err
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	earlier := make(map[string]bool)
	if st != nil {
		events, err := selfTestEvents(ctx, st, trap, started)
		if err != nil {
			return SelfTestResult{}, err
		}
		for _, ev := range events {
			earlier[ev.ID] = true
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return SelfTestResult{}, fmt.Errorf("traps: self-test request failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	res := SelfTestResult{
		TrapID:      trap.ID,
		TokenID:     trap.TokenID,
		DefangedURL: core.DefangURL(trap.CallbackURL),
		StatusCode:  resp.StatusCode,
		Latency:     time.Since(started),
	}

	// Direct Receiver returns 200 OK with X-Kyuu-Self-Test-Ack; Cloudflare Worker relays async and returns 401 or 404.
	if resp.StatusCode >= 500 {
		return res, fmt.Errorf("traps: self-test endpoint returned HTTP %d", resp.StatusCode)
	}
	if resp.Header.Get("X-Kyuu-Self-Test-Ack") == "1" {
		res.EventRecorded = true
	}

	if st != nil {
		events, err := selfTestEvents(ctx, st, trap, started)
		if err != nil {
			return res, err
		}
		for _, ev := range events {
			if !earlier[ev.ID] {
				res.EventRecorded = true
				res.EventID = ev.ID
				break
			}
		}
		if !res.EventRecorded {
			return res, errors.New("traps: self-test callback was not recorded in SQLite store")
		}
	}

	return res, nil
}

// selfTestEvents lists the self_test events of trap since the minute before started.
func selfTestEvents(ctx context.Context, st *store.Store, trap core.IssuedTrap, started time.Time) ([]core.TrapTriggerEvent, error) {
	events, err := st.ListTrapEvents(ctx, store.TrapEventFilter{
		Kind:  core.TrapEventSelfTest,
		Since: started.Add(-1 * time.Minute),
	})
	return slices.DeleteFunc(events, func(ev core.TrapTriggerEvent) bool {
		return (trap.ID == "" || ev.TrapID != trap.ID) && (trap.TokenID == "" || ev.TokenID != trap.TokenID)
	}), err
}
