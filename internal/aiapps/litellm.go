package aiapps

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const (
	appLiteLLM = "litellm"
	// litellmChangedBy is sent as litellm-changed-by so LiteLLM's audit log
	// names KYUU as the actor.
	litellmChangedBy = "kyuu-aiapps"
	maxStateBytes    = 256
	keyListPageSize  = 100
	maxKeyListPages  = 1000
)

// LiteLLM blocks and unblocks virtual keys on one LiteLLM proxy, using the
// master key. It is safe for concurrent use.
//
// Keys are addressed only by the hash LiteLLM stores in
// LiteLLM_VerificationToken.token (lowercase hex SHA-256 of the raw key).
// /key/info accepts that hash in every version checked (1.45-1.113);
// /key/block and /key/unblock exist from 1.48.0 and accept it from then on.
type LiteLLM struct {
	t *transport
}

// KeyState is the non-sensitive state of a virtual key. It never holds the
// raw key, the masked key name, spend or metadata.
type KeyState struct {
	TokenHash  string `json:"token_hash"`  // lowercase hex SHA-256, as stored by LiteLLM
	Blocked    bool   `json:"blocked"`     // after the call
	WasBlocked bool   `json:"was_blocked"` // before the call; true means BlockKey changed nothing
	KeyAlias   string `json:"key_alias,omitempty"`
	UserID     string `json:"user_id,omitempty"`
	TeamID     string `json:"team_id,omitempty"`
	CreatedBy  string `json:"created_by,omitempty"` // LiteLLM >= 1.5x
	Expires    string `json:"expires,omitempty"`
	Status     string `json:"status,omitempty"` // LiteLLM >= 1.10x: active, expired, revoked
}

// NewLiteLLM validates cfg and returns a client. cfg.APIKey must be the
// LiteLLM master key (or another proxy-admin key).
func NewLiteLLM(cfg Config) (*LiteLLM, error) {
	t, err := newTransport(appLiteLLM, cfg, map[string]string{"litellm-changed-by": litellmChangedBy})
	if err != nil {
		return nil, err
	}
	return &LiteLLM{t: t}, nil
}

// BlockKey blocks the key with the given hash and confirms it through
// /key/info. A key that is already blocked is left alone (WasBlocked true);
// only call UnblockKey to roll back when WasBlocked is false.
//
// When err is non-nil and the returned KeyState has a TokenHash, the block
// request may have reached LiteLLM.
func (c *LiteLLM) BlockKey(ctx context.Context, tokenHash string) (KeyState, error) {
	h, err := c.checkHash("block key", tokenHash)
	if err != nil {
		return KeyState{}, err
	}
	before, err := c.keyInfo(ctx, h)
	if err != nil {
		return KeyState{}, err
	}
	st := before
	st.WasBlocked = before.Blocked
	if before.Blocked {
		return st, nil
	}
	if err := c.setBlocked(ctx, h, true); err != nil {
		return st, err
	}
	after, err := c.keyInfo(ctx, h)
	if err != nil {
		return st, err
	}
	st.Blocked = after.Blocked
	if !after.Blocked {
		return st, c.t.fail("block key "+shortHash(h), 0, ErrNotApplied, "key is not blocked after /key/block")
	}
	return st, nil
}

// UnblockKey unblocks the key with the given hash and confirms it through
// /key/info. A key that is not blocked is left alone.
func (c *LiteLLM) UnblockKey(ctx context.Context, tokenHash string) error {
	h, err := c.checkHash("unblock key", tokenHash)
	if err != nil {
		return err
	}
	before, err := c.keyInfo(ctx, h)
	if err != nil {
		return err
	}
	if !before.Blocked {
		return nil
	}
	if err := c.setBlocked(ctx, h, false); err != nil {
		return err
	}
	after, err := c.keyInfo(ctx, h)
	if err != nil {
		return err
	}
	if after.Blocked {
		return c.t.fail("unblock key "+shortHash(h), 0, ErrNotApplied, "key is still blocked after /key/unblock")
	}
	return nil
}

// KeyFingerprint returns the 16-hex fingerprint KYUU forensics records for a stored token hash: the
// first 8 bytes of its SHA-256.
func KeyFingerprint(tokenHash string) string {
	sum := sha256.Sum256([]byte(tokenHash))
	return hex.EncodeToString(sum[:8])
}

// FindKeyByFingerprint pages through /key/list and returns the stored token hash whose KeyFingerprint
// is fingerprint. It fails with ErrNotFound when no key matches and ErrConflict when several do.
func (c *LiteLLM) FindKeyByFingerprint(ctx context.Context, fingerprint string) (string, error) {
	const op = "find key by fingerprint"
	fp := strings.ToLower(strings.TrimSpace(fingerprint))
	if len(fp) != 16 || strings.Trim(fp, "0123456789abcdef") != "" {
		return "", c.t.fail(op, 0, ErrInvalidArgument, "fingerprint must be 16 hex digits")
	}
	var found []string
	for page := 1; page <= maxKeyListPages; page++ {
		q := url.Values{"page": {strconv.Itoa(page)}, "size": {strconv.Itoa(keyListPageSize)}}
		status, body, err := c.request(ctx, op, http.MethodGet, "/key/list", q, nil)
		if err != nil {
			return "", err
		}
		var resp struct {
			Keys       []json.RawMessage `json:"keys"`
			TotalPages *int              `json:"total_pages"`
		}
		if json.Unmarshal(body, &resp) != nil || resp.Keys == nil {
			return "", c.t.fail(op, status, ErrBadResponse, "expected {keys, total_pages}")
		}
		for _, raw := range resp.Keys {
			h := listedKeyHash(raw)
			if len(h) == 64 && KeyFingerprint(h) == fp {
				found = append(found, strings.ToLower(h))
			}
		}
		if len(resp.Keys) == 0 || resp.TotalPages == nil || page >= *resp.TotalPages {
			break
		}
	}
	switch len(found) {
	case 0:
		return "", c.t.fail(op, 0, ErrNotFound, "no key has this fingerprint")
	case 1:
		return found[0], nil
	}
	return "", c.t.fail(op, 0, ErrConflict, "several keys have this fingerprint")
}

// listedKeyHash reads one /key/list entry: a hash string, or an object with a token field.
func listedKeyHash(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var obj struct {
		Token string `json:"token"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		return obj.Token
	}
	return ""
}

// checkHash accepts 64 hex digits and lowercases them. Raw keys are refused
// and nothing the caller passed is echoed.
func (c *LiteLLM) checkHash(op, tokenHash string) (string, error) {
	h := strings.TrimSpace(tokenHash)
	if strings.HasPrefix(h, "sk-") {
		return "", c.t.fail(op, 0, ErrInvalidArgument,
			"raw keys are refused; pass the SHA-256 hash stored in LiteLLM_VerificationToken.token")
	}
	if len(h) != 64 {
		return "", c.t.fail(op, 0, ErrInvalidArgument, "token hash must be 64 hex digits")
	}
	for i := 0; i < len(h); i++ {
		if !isHexDigit(h[i]) {
			return "", c.t.fail(op, 0, ErrInvalidArgument, "token hash must be 64 hex digits")
		}
	}
	return strings.ToLower(h), nil
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// shortHash keeps operation names short; a token hash is not a credential.
func shortHash(h string) string { return h[:12] + "..." }

func (c *LiteLLM) keyInfo(ctx context.Context, h string) (KeyState, error) {
	op := "get key info " + shortHash(h)
	status, body, err := c.request(ctx, op, http.MethodGet, "/key/info", url.Values{"key": {h}}, nil)
	if err != nil {
		return KeyState{}, err
	}
	var resp struct {
		Key  *string `json:"key"`
		Info *struct {
			Blocked   *bool           `json:"blocked"`
			KeyAlias  json.RawMessage `json:"key_alias"`
			UserID    json.RawMessage `json:"user_id"`
			TeamID    json.RawMessage `json:"team_id"`
			CreatedBy json.RawMessage `json:"created_by"`
			Expires   json.RawMessage `json:"expires"`
			Status    json.RawMessage `json:"status"`
		} `json:"info"`
	}
	if json.Unmarshal(body, &resp) != nil || resp.Info == nil {
		return KeyState{}, c.t.fail(op, status, ErrBadResponse, "expected {key, info}")
	}
	if resp.Key != nil && !strings.EqualFold(*resp.Key, h) {
		return KeyState{}, c.t.fail(op, status, ErrBadResponse, "response describes a different key")
	}
	st := KeyState{
		TokenHash: h,
		Blocked:   resp.Info.Blocked != nil && *resp.Info.Blocked,
		KeyAlias:  stateString(resp.Info.KeyAlias),
		UserID:    stateString(resp.Info.UserID),
		TeamID:    stateString(resp.Info.TeamID),
		CreatedBy: stateString(resp.Info.CreatedBy),
		Expires:   stateString(resp.Info.Expires),
		Status:    stateString(resp.Info.Status),
	}
	if st.Status == "deleted" {
		// LiteLLM >= 1.10x serves deleted keys from an archive table.
		return KeyState{}, c.t.fail(op, status, ErrNotFound, "key was deleted")
	}
	return st, nil
}

func (c *LiteLLM) setBlocked(ctx context.Context, h string, blocked bool) error {
	op, path := "unblock key "+shortHash(h), "/key/unblock"
	if blocked {
		op, path = "block key "+shortHash(h), "/key/block"
	}
	_, _, err := c.request(ctx, op, http.MethodPost, path, nil, map[string]string{"key": h})
	return err
}

func (c *LiteLLM) request(ctx context.Context, op, method, path string, query url.Values, payload any) (int, []byte, error) {
	status, body, err := c.t.do(ctx, op, method, path, query, payload)
	if err != nil {
		return status, nil, err
	}
	if !isSuccess(status) {
		e := &Error{App: appLiteLLM, Op: op, Status: status, Kind: statusKind(status)}
		var v struct {
			Detail any `json:"detail"`
		}
		if status == http.StatusNotFound && json.Unmarshal(body, &v) == nil && v.Detail == "Not Found" {
			// FastAPI's answer for a missing route, not LiteLLM's "key not found".
			e.Kind, e.Detail = ErrUnsupported, "endpoint missing on this LiteLLM (/key/block and /key/unblock need >= 1.48.0)"
		}
		return status, nil, e
	}
	return status, body, nil
}

// stateString returns a JSON string value, truncated; other types give "".
func stateString(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return truncateUTF8(s, maxStateBytes)
}
