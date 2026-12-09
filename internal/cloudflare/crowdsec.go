package cloudflare

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

// DefaultCrowdSecScenario is the canonical CrowdSec scenario identifier for internal canary triggers.
const DefaultCrowdSecScenario = "kyuu/internal-canary-trigger"

var (
	// ErrCrowdSecDisabled is returned when CrowdSec signal sharing is not explicitly enabled.
	ErrCrowdSecDisabled = errors.New("cloudflare: CrowdSec signal sharing is disabled by default")
	// ErrNonIntrusionSignalRejected prevents external recon noise, self-tests, or public scanner hits from poisoning CrowdSec.
	ErrNonIntrusionSignalRejected = errors.New("cloudflare: only confirmed internal canary intrusion events may be shared with CrowdSec")
)

// CrowdSecConfig configures the optional passive CrowdSec Local API (LAPI) signal client (PRD 3.3 & 5.2 P1).
type CrowdSecConfig struct {
	Enabled          bool // Strictly false by default
	LAPIURL          string
	MachineID        string
	PasswordVaultRef string // Watcher password reference in encrypted Vault (for /v1/watchers/login)
	TokenVaultRef    string // Alternative pre-issued LAPI bearer token reference in encrypted Vault
	Scenario         string
	HTTPClient       *http.Client
}

// DefaultCrowdSecConfig returns the safe default-disabled CrowdSec configuration.
func DefaultCrowdSecConfig() CrowdSecConfig {
	return CrowdSecConfig{
		Enabled:  false,
		Scenario: DefaultCrowdSecScenario,
	}
}

// CrowdSecSignal represents one passive attacker IP signal submitted to CrowdSec LAPI `/v1/signals`.
type CrowdSecSignal struct {
	MachineID    string               `json:"machine_id"`
	Scenario     string               `json:"scenario"`
	ScenarioHash string               `json:"scenario_hash"`
	Message      string               `json:"message"`
	StartAt      string               `json:"start_at"`
	StopAt       string               `json:"stop_at"`
	Source       CrowdSecSignalSource `json:"source"`
	Context      []CrowdSecContextKV  `json:"context,omitempty"`
}

// CrowdSecSignalSource identifies the attacker IP observed using an internal canary.
type CrowdSecSignalSource struct {
	Scope    string `json:"scope"`
	Value    string `json:"value"`
	IP       string `json:"ip"`
	ASNumber string `json:"as_number,omitempty"`
	CN       string `json:"cn,omitempty"`
}

// CrowdSecContextKV holds sanitized non-secret metadata attached to a CrowdSec signal.
type CrowdSecContextKV struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// CrowdSecClient submits internal-canary-captured attacker source IPs to a CrowdSec LAPI endpoint.
// It performs strictly passive telemetry sharing with zero outbound connections or probes toward attacker IPs (PRD 5.3).
type CrowdSecClient struct {
	mu          sync.Mutex
	cfg         CrowdSecConfig
	lapiHost    string
	vault       *security.Vault
	ledger      *security.Ledger
	cachedJWT   string
	jwtExpireAt time.Time
}

// NewCrowdSecClient constructs an optional passive CrowdSec LAPI signal client.
func NewCrowdSecClient(cfg CrowdSecConfig, vault *security.Vault, ledger *security.Ledger) (*CrowdSecClient, error) {
	if strings.TrimSpace(cfg.Scenario) == "" {
		cfg.Scenario = DefaultCrowdSecScenario
	}
	if strings.TrimSpace(cfg.MachineID) == "" {
		cfg.MachineID = "kyuu-sensor"
	}

	c := &CrowdSecClient{
		cfg:    cfg,
		vault:  vault,
		ledger: ledger,
	}
	if !cfg.Enabled {
		return c, nil
	}
	if vault == nil {
		return nil, ErrVaultRequired
	}
	rawURL := strings.TrimSpace(cfg.LAPIURL)
	if rawURL == "" {
		return nil, errors.New("cloudflare: crowdsec lapi_url is required when enabled")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, fmt.Errorf("cloudflare: invalid crowdsec lapi_url %q", cfg.LAPIURL)
	}
	c.lapiHost = parsed.Hostname()

	hasPassRef := strings.TrimSpace(cfg.PasswordVaultRef) != ""
	hasTokRef := strings.TrimSpace(cfg.TokenVaultRef) != ""
	if !hasPassRef && !hasTokRef {
		return nil, ErrTokenRefRequired
	}
	if hasPassRef {
		if _, err := validateVaultRef(cfg.PasswordVaultRef); err != nil {
			return nil, err
		}
	}
	if hasTokRef {
		if _, err := validateVaultRef(cfg.TokenVaultRef); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// Enabled reports whether passive CrowdSec signal sharing is enabled.
func (c *CrowdSecClient) Enabled() bool {
	return c != nil && c.cfg.Enabled
}

// SubmitCanarySignal validates that event is a genuine internal canary intrusion and passively submits
// the attacker's source IP and scenario metadata to CrowdSec LAPI `/v1/signals`.
func (c *CrowdSecClient) SubmitCanarySignal(ctx context.Context, event core.TrapTriggerEvent) (CrowdSecSignal, error) {
	if err := ctx.Err(); err != nil {
		return CrowdSecSignal{}, err
	}
	if c == nil || !c.cfg.Enabled {
		return CrowdSecSignal{}, ErrCrowdSecDisabled
	}
	if c.vault == nil {
		return CrowdSecSignal{}, ErrVaultRequired
	}

	// Filter strictly to confirmed internal-canary intrusion events (excluding self-tests, public leaks, and external recon).
	if event.SelfTest || event.PublicScanner || event.Tier != core.TrapTierInternal || event.Kind != core.TrapEventIntrusion {
		return CrowdSecSignal{}, ErrNonIntrusionSignalRejected
	}

	attackerIP, err := validatePublicAttackerIP(event.SourceIP)
	if err != nil {
		return CrowdSecSignal{}, err
	}
	// Extra defensive invariant (PRD 5.3 Strictly No Hack-Back): never dial or post toward the attacker IP itself.
	if strings.EqualFold(c.lapiHost, attackerIP) {
		return CrowdSecSignal{}, errors.New("cloudflare: lapi_url host matches attacker source IP; refusing outbound connection")
	}

	ts := event.TriggeredAt.UTC()
	if event.TriggeredAt.IsZero() {
		ts = time.Now().UTC()
	}
	tsFormatted := ts.Format(time.RFC3339)

	scenario := sanitizeScenarioName(c.cfg.Scenario)
	scenSum := sha256.Sum256([]byte(scenario))
	scenHash := hex.EncodeToString(scenSum[:])

	hostLabel := sanitizeCleanLabel(event.Host, "host")
	trapLabel := sanitizeCleanLabel(event.TrapID, "internal-canary")

	sig := CrowdSecSignal{
		MachineID:    sanitizeCleanLabel(c.cfg.MachineID, "kyuu-sensor"),
		Scenario:     scenario,
		ScenarioHash: scenHash,
		Message:      fmt.Sprintf("KYUU internal canary triggered on %s (%s)", hostLabel, trapLabel),
		StartAt:      tsFormatted,
		StopAt:       tsFormatted,
		Source: CrowdSecSignalSource{
			Scope:    "ip",
			Value:    attackerIP,
			IP:       attackerIP,
			ASNumber: sanitizeCleanLabel(event.ASN, ""),
			CN:       sanitizeCleanLabel(event.Country, ""),
		},
		Context: []CrowdSecContextKV{
			{Key: "trap_id", Value: trapLabel},
			{Key: "target_host", Value: hostLabel},
			{Key: "tier", Value: string(core.TrapTierInternal)},
		},
	}

	jwtToken, err := c.resolveAuthToken(ctx)
	if err != nil {
		return CrowdSecSignal{}, err
	}

	body, err := json.Marshal([]CrowdSecSignal{sig})
	if err != nil {
		return CrowdSecSignal{}, err
	}

	base := strings.TrimRight(strings.TrimSpace(c.cfg.LAPIURL), "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/signals", bytes.NewReader(body))
	if err != nil {
		return CrowdSecSignal{}, err
	}
	req.Header.Set("Authorization", "Bearer "+jwtToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "kyuu-crowdsec-signal/0.2")

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return CrowdSecSignal{}, fmt.Errorf("cloudflare: POST CrowdSec /v1/signals failed: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512*1024))
	_ = resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return CrowdSecSignal{}, fmt.Errorf("cloudflare: CrowdSec LAPI /v1/signals returned HTTP %d", resp.StatusCode)
	}

	if c.ledger != nil {
		_, _ = c.ledger.Append("crowdsec.signal.submit", "kyuu", attackerIP, map[string]string{
			"trap_id":       trapLabel,
			"trap_event_id": sanitizeCleanLabel(event.ID, ""),
			"host":          hostLabel,
			"scenario":      scenario,
			"source_ip":     attackerIP,
		})
	}

	return sig, nil
}

type crowdSecLoginRequest struct {
	MachineID string   `json:"machine_id"`
	Password  string   `json:"password"`
	Scenarios []string `json:"scenarios"`
}

type crowdSecLoginResponse struct {
	Code   int    `json:"code"`
	Expire string `json:"expire"`
	Token  string `json:"token"`
}

func (c *CrowdSecClient) resolveAuthToken(ctx context.Context) (string, error) {
	if tokRef := strings.TrimSpace(c.cfg.TokenVaultRef); tokRef != "" {
		tok, err := c.vault.Get(tokRef)
		if err != nil {
			return "", fmt.Errorf("cloudflare: resolve CrowdSec token ref %q: %w", tokRef, err)
		}
		tok = strings.TrimSpace(tok)
		if tok == "" {
			return "", errors.New("cloudflare: empty CrowdSec token in vault")
		}
		return tok, nil
	}

	now := time.Now().UTC()
	c.mu.Lock()
	if c.cachedJWT != "" && now.Add(30*time.Second).Before(c.jwtExpireAt) {
		tok := c.cachedJWT
		c.mu.Unlock()
		return tok, nil
	}
	c.mu.Unlock()

	pass, err := c.vault.Get(c.cfg.PasswordVaultRef)
	if err != nil {
		return "", fmt.Errorf("cloudflare: resolve CrowdSec password ref %q: %w", c.cfg.PasswordVaultRef, err)
	}
	if strings.TrimSpace(pass) == "" {
		return "", errors.New("cloudflare: empty CrowdSec password in vault")
	}

	loginPayload, err := json.Marshal(crowdSecLoginRequest{
		MachineID: sanitizeCleanLabel(c.cfg.MachineID, "kyuu-sensor"),
		Password:  pass,
		Scenarios: []string{sanitizeScenarioName(c.cfg.Scenario)},
	})
	if err != nil {
		return "", err
	}

	base := strings.TrimRight(strings.TrimSpace(c.cfg.LAPIURL), "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/watchers/login", bytes.NewReader(loginPayload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "kyuu-crowdsec-signal/0.2")

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return "", fmt.Errorf("cloudflare: POST CrowdSec /v1/watchers/login failed: %w", err)
	}
	rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	_ = resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("cloudflare: CrowdSec LAPI login failed with HTTP %d", resp.StatusCode)
	}

	var parsed crowdSecLoginResponse
	if err := json.Unmarshal(rawResp, &parsed); err != nil {
		return "", fmt.Errorf("cloudflare: decode CrowdSec login response: %w", err)
	}
	tok := strings.TrimSpace(parsed.Token)
	if tok == "" {
		return "", errors.New("cloudflare: CrowdSec login returned empty JWT")
	}

	exp := now.Add(15 * time.Minute)
	if parsedExp, err := time.Parse(time.RFC3339, strings.TrimSpace(parsed.Expire)); err == nil {
		exp = parsedExp.UTC()
	}

	c.mu.Lock()
	c.cachedJWT = tok
	c.jwtExpireAt = exp
	c.mu.Unlock()
	return tok, nil
}

func (c *CrowdSecClient) httpClient() *http.Client {
	if c.cfg.HTTPClient != nil {
		return c.cfg.HTTPClient
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func sanitizeScenarioName(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '/' || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return DefaultCrowdSecScenario
	}
	return b.String()
}

// RegisterAll registers the built-in virtual-patch RemediationTemplate (and optional read-only ExposureCollector) into reg.
func RegisterAll(reg *core.Registry, collector *ExposureCollector) error {
	if reg == nil {
		return errors.New("cloudflare: nil registry")
	}
	if err := reg.RegisterRemediationTemplate(NewVirtualPatchTemplate()); err != nil {
		return err
	}
	if collector != nil {
		if err := reg.RegisterCollector(collector); err != nil {
			return err
		}
	}
	return nil
}
