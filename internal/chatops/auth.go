package chatops

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

// SlackMaxTimestampSkew enforces the 5-minute replay window on X-Slack-Request-Timestamp.
const SlackMaxTimestampSkew = 5 * time.Minute

// DiscordMaxTimestampSkew enforces the same 5-minute replay window on X-Signature-Timestamp.
const DiscordMaxTimestampSkew = 5 * time.Minute

// Canonical ChatOps interactive mutation names recorded in security.Ledger.
const (
	MutationCreateIssue            = "create_issue"
	MutationApproveCloudflareBlock = "approve_cloudflare_block"
	MutationAllowlist              = "allowlist"
)

var (
	// ErrInvalidSignature indicates failed cryptographic verification of an incoming ChatOps payload.
	ErrInvalidSignature = errors.New("chatops: invalid request signature")
	// ErrTimestampExpired indicates a request timestamp outside the allowed replay window.
	ErrTimestampExpired = errors.New("chatops: request timestamp outside 5-minute replay window")
	// ErrUnauthorizedApprover indicates the acting chat user ID is not in AllowedApprovers.
	ErrUnauthorizedApprover = errors.New("chatops: user is not in allowed approvers list")
	// ErrAuditLedgerRequired indicates interactive mutations were attempted without an active Audit Ledger.
	ErrAuditLedgerRequired = errors.New("chatops: security.Ledger is required for interactive mutations")
)

// ComputeSlackSignature computes "v0=<hex-hmac-sha256>" over "v0:<timestamp>:<body>".
func ComputeSlackSignature(signingSecret, timestamp string, rawBody []byte) string {
	mac := hmac.New(sha256.New, []byte(signingSecret))
	mac.Write([]byte("v0:"))
	mac.Write([]byte(timestamp))
	mac.Write([]byte(":"))
	mac.Write(rawBody)
	return "v0=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifySlackSignature verifies Slack's X-Slack-Signature (v0=<HMAC-SHA256>) and 5-minute replay guard.
func VerifySlackSignature(signingSecret, signatureHeader, timestampHeader string, rawBody []byte, now time.Time) error {
	secret := strings.TrimSpace(signingSecret)
	sig := strings.TrimSpace(signatureHeader)
	tsStr := strings.TrimSpace(timestampHeader)
	if secret == "" || sig == "" || tsStr == "" {
		return ErrInvalidSignature
	}
	if !strings.HasPrefix(sig, "v0=") {
		return ErrInvalidSignature
	}
	tsSec, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return ErrInvalidSignature
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	reqTime := time.Unix(tsSec, 0).UTC()
	skew := now.UTC().Sub(reqTime)
	if skew < -SlackMaxTimestampSkew || skew > SlackMaxTimestampSkew {
		return ErrTimestampExpired
	}
	expected := ComputeSlackSignature(secret, tsStr, rawBody)
	if !hmac.Equal([]byte(expected), []byte(sig)) {
		return ErrInvalidSignature
	}
	return nil
}

// VerifySlackRequest verifies X-Slack-Signature and X-Slack-Request-Timestamp headers on r.
func VerifySlackRequest(r *http.Request, rawBody []byte, signingSecret string, now time.Time) error {
	if r == nil {
		return ErrInvalidSignature
	}
	return VerifySlackSignature(
		signingSecret,
		r.Header.Get("X-Slack-Signature"),
		r.Header.Get("X-Slack-Request-Timestamp"),
		rawBody,
		now,
	)
}

// VerifyDiscordSignature verifies Discord's Ed25519 request signature (X-Signature-Ed25519 + X-Signature-Timestamp)
// using Go stdlib crypto/ed25519, including a 5-minute replay window.
func VerifyDiscordSignature(publicKeyHex, signatureHex, timestampHeader string, rawBody []byte) error {
	return VerifyDiscordSignatureAt(publicKeyHex, signatureHex, timestampHeader, rawBody, time.Now().UTC())
}

// VerifyDiscordSignatureAt verifies Discord's Ed25519 signature and timestamp freshness relative to now.
func VerifyDiscordSignatureAt(publicKeyHex, signatureHex, timestampHeader string, rawBody []byte, now time.Time) error {
	pubHex := strings.TrimSpace(publicKeyHex)
	sigHex := strings.TrimSpace(signatureHex)
	ts := strings.TrimSpace(timestampHeader)
	if pubHex == "" || sigHex == "" || ts == "" {
		return ErrInvalidSignature
	}
	tsSec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return ErrInvalidSignature
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	skew := now.UTC().Sub(time.Unix(tsSec, 0).UTC())
	if skew < -DiscordMaxTimestampSkew || skew > DiscordMaxTimestampSkew {
		return ErrTimestampExpired
	}
	pubBytes, err := hex.DecodeString(pubHex)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return ErrInvalidSignature
	}
	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	msg := make([]byte, 0, len(ts)+len(rawBody))
	msg = append(msg, []byte(ts)...)
	msg = append(msg, rawBody...)
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), msg, sigBytes) {
		return ErrInvalidSignature
	}
	return nil
}

// VerifyDiscordRequest verifies X-Signature-Ed25519 and X-Signature-Timestamp headers on r.
func VerifyDiscordRequest(r *http.Request, rawBody []byte, publicKeyHex string) error {
	if r == nil {
		return ErrInvalidSignature
	}
	return VerifyDiscordSignature(
		publicKeyHex,
		r.Header.Get("X-Signature-Ed25519"),
		r.Header.Get("X-Signature-Timestamp"),
		rawBody,
	)
}

// Authorizer enforces the strict AllowedApprovers allowlist on interactive ChatOps mutations
// and records every approved or rejected attempt to security.Ledger BEFORE action execution.
type Authorizer struct {
	AllowedApprovers []string
	Ledger           *security.Ledger
}

// NewAuthorizer constructs an Authorizer with normalized approver IDs and mandatory Audit Ledger.
func NewAuthorizer(allowedApprovers []string, ledger *security.Ledger) *Authorizer {
	cleaned := make([]string, 0, len(allowedApprovers))
	seen := make(map[string]bool, len(allowedApprovers))
	for _, id := range allowedApprovers {
		t := strings.TrimSpace(id)
		if t != "" && !seen[t] {
			seen[t] = true
			cleaned = append(cleaned, t)
		}
	}
	return &Authorizer{
		AllowedApprovers: cleaned,
		Ledger:           ledger,
	}
}

// IsAllowed reports whether userID (either bare "U123" or scoped "slack:U123") is in AllowedApprovers.
func (a *Authorizer) IsAllowed(platform, userID string) bool {
	if a == nil {
		return false
	}
	uid := strings.TrimSpace(userID)
	plat := strings.ToLower(strings.TrimSpace(platform))
	if uid == "" {
		return false
	}
	scoped := uid
	if plat != "" && !strings.HasPrefix(strings.ToLower(uid), plat+":") {
		scoped = plat + ":" + uid
	}
	for _, entry := range a.AllowedApprovers {
		e := strings.TrimSpace(entry)
		if e == uid || strings.EqualFold(e, scoped) {
			return true
		}
	}
	return false
}

// AuthorizeMutation verifies userID against AllowedApprovers and writes a tamper-evident entry
// to security.Ledger BEFORE any interactive mutation executes.
func (a *Authorizer) AuthorizeMutation(platform, userID, mutation, target string, details map[string]string) error {
	if a == nil || a.Ledger == nil {
		return ErrAuditLedgerRequired
	}
	plat := strings.ToLower(strings.TrimSpace(platform))
	if plat == "" {
		plat = "chatops"
	}
	uid := core.SanitizeUntrustedText(strings.TrimSpace(userID), 80)
	actor := plat + ":unknown"
	if uid != "" {
		actor = plat + ":" + uid
	}
	safeTarget := core.SanitizeUntrustedText(strings.TrimSpace(target), 160)
	safeMutation := core.SanitizeUntrustedText(strings.TrimSpace(mutation), 80)

	meta := make(map[string]string, len(details)+4)
	for k, v := range details {
		meta[core.SanitizeUntrustedText(k, 64)] = core.SanitizeUntrustedText(v, 200)
	}
	meta["platform"] = plat
	meta["user_id"] = uid
	meta["mutation"] = safeMutation

	if !a.IsAllowed(plat, strings.TrimSpace(userID)) {
		meta["decision"] = "rejected"
		if _, err := a.Ledger.Append("chatops.mutation.rejected", actor, safeTarget, meta); err != nil {
			return fmt.Errorf("chatops: append rejection to ledger: %w", err)
		}
		return fmt.Errorf("%w: %s", ErrUnauthorizedApprover, actor)
	}

	meta["decision"] = "approved"
	if _, err := a.Ledger.Append("chatops.mutation.approved", actor, safeTarget, meta); err != nil {
		return fmt.Errorf("chatops: append approval to ledger: %w", err)
	}
	return nil
}
