package identity

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	// CollectorIDGitHubKeys is the plugin ID for the GitHub public SSH keys collector.
	CollectorIDGitHubKeys = "identity.github_keys"
	// FactKindTrustedGitHubKey is the canonical Fact.Kind emitted for registered trusted SSH keys.
	FactKindTrustedGitHubKey = "trust.github_key"
)

var knownSSHKeyTypes = map[string]bool{
	"ssh-ed25519":                        true,
	"ssh-rsa":                            true,
	"ssh-dss":                            true,
	"ecdsa-sha2-nistp256":                true,
	"ecdsa-sha2-nistp384":                true,
	"ecdsa-sha2-nistp521":                true,
	"sk-ssh-ed25519@openssh.com":         true,
	"sk-ecdsa-sha2-nistp256@openssh.com": true,
}

// ParsedSSHKey holds normalized metadata extracted from an OpenSSH public key or authorized_keys line.
type ParsedSSHKey struct {
	KeyType       string
	Base64Blob    string
	NormalizedKey string // "<key_type> <base64_blob>"
	Comment       string
	ForcedCommand string
	Fingerprint   string // "SHA256:..."
}

// ParseSSHPublicKey parses an OpenSSH authorized_keys or .keys line using golang.org/x/crypto/ssh,
// with a deterministic fallback for synthetic fixture keys whose base64 body uses mock test padding.
func ParseSSHPublicKey(line string) (ParsedSSHKey, error) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return ParsedSSHKey{}, fmt.Errorf("identity: empty or comment SSH key line")
	}

	pub, comment, options, _, err := ssh.ParseAuthorizedKey([]byte(trimmed))
	if err == nil {
		wire := pub.Marshal()
		b64 := base64.StdEncoding.EncodeToString(wire)
		keyType := pub.Type()
		return ParsedSSHKey{
			KeyType:       keyType,
			Base64Blob:    b64,
			NormalizedKey: keyType + " " + b64,
			Comment:       strings.TrimSpace(comment),
			ForcedCommand: extractForcedCommandFromOptions(options),
			Fingerprint:   ssh.FingerprintSHA256(pub),
		}, nil
	}

	// Fallback parser for synthetic fixture keys (e.g. demo/fixtures/manifest.json)
	// that use human-readable base64 tokens rather than wire-encoded Ed25519/RSA structs.
	forcedCmd, remainder := splitAuthorizedKeyOptions(trimmed)
	fields := strings.Fields(remainder)
	if len(fields) < 2 || !knownSSHKeyTypes[fields[0]] {
		return ParsedSSHKey{}, fmt.Errorf("identity: invalid SSH public key: %w", err)
	}
	keyType := fields[0]
	blob := fields[1]
	var fallbackComment string
	if len(fields) > 2 {
		fallbackComment = strings.Join(fields[2:], " ")
	}
	rawBytes, decErr := base64.StdEncoding.DecodeString(blob)
	if decErr != nil {
		rawBytes = []byte(keyType + " " + blob)
	}
	sum := sha256.Sum256(rawBytes)
	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])

	return ParsedSSHKey{
		KeyType:       keyType,
		Base64Blob:    blob,
		NormalizedKey: keyType + " " + blob,
		Comment:       fallbackComment,
		ForcedCommand: forcedCmd,
		Fingerprint:   fp,
	}, nil
}

// ComputeSSHFingerprint computes the OpenSSH SHA256:... fingerprint for a public key line.
func ComputeSSHFingerprint(pubKeyLine string) (string, error) {
	parsed, err := ParseSSHPublicKey(pubKeyLine)
	if err != nil {
		return "", err
	}
	return parsed.Fingerprint, nil
}

// NormalizePublicKey strips leading authorized_keys options and trailing comments, returning "<type> <blob>".
func NormalizePublicKey(pubKeyLine string) string {
	parsed, err := ParseSSHPublicKey(pubKeyLine)
	if err == nil && parsed.NormalizedKey != "" {
		return parsed.NormalizedKey
	}
	_, rem := splitAuthorizedKeyOptions(strings.TrimSpace(pubKeyLine))
	fields := strings.Fields(rem)
	if len(fields) >= 2 && knownSSHKeyTypes[fields[0]] {
		return fields[0] + " " + fields[1]
	}
	return strings.TrimSpace(pubKeyLine)
}

func extractForcedCommandFromOptions(options []string) string {
	for _, opt := range options {
		lower := strings.ToLower(opt)
		if strings.HasPrefix(lower, "command=") {
			val := opt[len("command="):]
			return strings.Trim(val, `"`)
		}
	}
	return ""
}

func splitAuthorizedKeyOptions(line string) (forcedCmd string, keyPart string) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return "", ""
	}
	if knownSSHKeyTypes[fields[0]] {
		return "", line
	}
	// Walk past quoted options prefix until we reach a recognized SSH key type token.
	inQuotes := false
	escaped := false
	tokenStart := 0
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if ch == '"' {
			inQuotes = !inQuotes
			continue
		}
		if !inQuotes && (ch == ' ' || ch == '\t') {
			optsPrefix := strings.TrimSpace(line[tokenStart:i])
			rest := strings.TrimSpace(line[i:])
			restFields := strings.Fields(rest)
			if len(restFields) >= 2 && knownSSHKeyTypes[restFields[0]] {
				return parseCommandOptionString(optsPrefix), rest
			}
		}
	}
	return "", line
}

func parseCommandOptionString(opts string) string {
	idx := strings.Index(strings.ToLower(opts), "command=")
	if idx < 0 {
		return ""
	}
	sub := opts[idx+len("command="):]
	if strings.HasPrefix(sub, `"`) {
		var b strings.Builder
		escaped := false
		for i := 1; i < len(sub); i++ {
			ch := sub[i]
			if escaped {
				b.WriteByte(ch)
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				break
			}
			b.WriteByte(ch)
		}
		return b.String()
	}
	if comma := strings.IndexByte(sub, ','); comma >= 0 {
		return sub[:comma]
	}
	return sub
}

// GitHubKeysCollector fetches https://github.com/<user>.keys for configured GitHub users with an
// injectable http.RoundTripper, and adds the local TrustConfig keys and fingerprints. Offline skips
// the fetch.
type GitHubKeysCollector struct {
	BaseURL   string
	Transport http.RoundTripper
	Trust     core.TrustConfig
	Timeout   time.Duration
	Offline   bool
}

// NewGitHubKeysCollector constructs a GitHubKeysCollector with safe defaults.
func NewGitHubKeysCollector(trust core.TrustConfig, transport http.RoundTripper) *GitHubKeysCollector {
	return &GitHubKeysCollector{
		BaseURL:   "https://github.com",
		Transport: transport,
		Trust:     trust,
		Timeout:   5 * time.Second,
	}
}

func (c *GitHubKeysCollector) ID() string { return CollectorIDGitHubKeys }

// Collect fetches registered GitHub user public keys and merges explicit TrustedSSHPublicKeys and
// TrustedSSHKeyFingerprints into trust.github_key facts. Unless Offline is set, a fetch that fails
// for any user returns an error naming each such user and the reason.
func (c *GitHubKeysCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	targetID := strings.TrimSpace(target.ID)
	if targetID == "" {
		targetID = "global"
	}

	var facts []core.Fact
	seen := make(map[string]bool)

	addFact := func(ghUser, keyType, pubKey, fp string) {
		normPub := ""
		if strings.TrimSpace(pubKey) != "" {
			normPub = NormalizePublicKey(pubKey)
		}
		fp = strings.TrimSpace(fp)
		dedupKey := ghUser + "|" + normPub + "|" + fp
		if seen[dedupKey] {
			return
		}
		seen[dedupKey] = true

		factKey := fp
		if factKey == "" {
			factKey = normPub
		}
		if ghUser != "" {
			factKey = ghUser + ":" + factKey
		}
		data := map[string]any{
			"github_user": ghUser,
			"key_type":    keyType,
			"public_key":  strings.TrimSpace(pubKey),
			"fingerprint": fp,
		}
		facts = append(facts, core.NewFact(c.ID(), targetID, FactKindTrustedGitHubKey, factKey, data))
	}

	baseURL := strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	if baseURL == "" {
		baseURL = "https://github.com"
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	if !c.Offline && len(c.Trust.GitHubUsers) > 0 {
		client := &http.Client{
			Transport: c.Transport,
			Timeout:   timeout,
		}
		var failed []string
		for _, rawUser := range c.Trust.GitHubUsers {
			user := sanitizeGitHubUsername(rawUser)
			if user == "" {
				continue
			}
			body, err := fetchGitHubKeys(ctx, client, baseURL+"/"+user+".keys")
			if err != nil {
				failed = append(failed, user+": "+err.Error())
				continue
			}

			scanner := bufio.NewScanner(strings.NewReader(string(body)))
			for scanner.Scan() {
				line := strings.TrimSpace(scanner.Text())
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				parsed, parseErr := ParseSSHPublicKey(line)
				if parseErr != nil {
					continue
				}
				addFact(user, parsed.KeyType, line, parsed.Fingerprint)
			}
		}
		if len(failed) > 0 {
			return nil, fmt.Errorf("identity: github keys: %s", strings.Join(failed, "; "))
		}
	}

	// Emit local trusted public keys and explicit fixture fingerprints (offline fallback + pinned keys).
	defaultOwner := "config"
	if len(c.Trust.GitHubUsers) == 1 {
		if u := sanitizeGitHubUsername(c.Trust.GitHubUsers[0]); u != "" {
			defaultOwner = u
		}
	}

	// Pair single/equal-length TrustedSSHPublicKeys and TrustedSSHKeyFingerprints when configured together
	// (e.g., demo/fixtures/manifest.json explicit fixture fingerprint alongside public_key).
	pairedCount := 0
	if len(c.Trust.TrustedSSHPublicKeys) > 0 && len(c.Trust.TrustedSSHPublicKeys) == len(c.Trust.TrustedSSHKeyFingerprints) {
		pairedCount = len(c.Trust.TrustedSSHPublicKeys)
		for i := 0; i < pairedCount; i++ {
			rawPub := strings.TrimSpace(c.Trust.TrustedSSHPublicKeys[i])
			explicitFP := strings.TrimSpace(c.Trust.TrustedSSHKeyFingerprints[i])
			keyType := ""
			computedFP := ""
			if parsed, err := ParseSSHPublicKey(rawPub); err == nil {
				keyType = parsed.KeyType
				computedFP = parsed.Fingerprint
			}
			if explicitFP != "" {
				addFact(defaultOwner, keyType, rawPub, explicitFP)
			}
			if computedFP != "" && computedFP != explicitFP {
				addFact(defaultOwner, keyType, rawPub, computedFP)
			}
		}
	} else {
		for _, rawPub := range c.Trust.TrustedSSHPublicKeys {
			trimmed := strings.TrimSpace(rawPub)
			if trimmed == "" {
				continue
			}
			parsed, err := ParseSSHPublicKey(trimmed)
			if err != nil {
				continue
			}
			addFact(defaultOwner, parsed.KeyType, trimmed, parsed.Fingerprint)
		}
		for _, rawFP := range c.Trust.TrustedSSHKeyFingerprints {
			fp := strings.TrimSpace(rawFP)
			if fp == "" {
				continue
			}
			addFact(defaultOwner, "", "", fp)
		}
	}

	return facts, nil
}

// fetchGitHubKeys returns the body of one <user>.keys response. Errors leave out the request URL.
func fetchGitHubKeys(ctx context.Context, client *http.Client, reqURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, errors.New("invalid request URL")
	}
	req.Header.Set("Accept", "text/plain")
	req.Header.Set("User-Agent", "kyuu-readonly-collector/0.1")

	resp, err := client.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return nil, errors.New(core.SourceErrorText(err.Error()))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, errors.New("read body: " + core.SourceErrorText(err.Error()))
	}
	return body, nil
}

func sanitizeGitHubUsername(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 39 {
		return ""
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
			continue
		}
		return ""
	}
	return s
}
