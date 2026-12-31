package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// ErrPlaintextSecretInEvidence is returned when raw secret values are detected in Finding.Evidence.
var ErrPlaintextSecretInEvidence = errors.New("core: plaintext secret value prohibited in evidence")

// RiskLevel defines visual and semantic severity labels.
type RiskLevel string

const (
	RiskIntrusion RiskLevel = "INTRUSION"
	RiskCritical  RiskLevel = "CRITICAL"
	RiskHigh      RiskLevel = "HIGH"
	RiskMedium    RiskLevel = "MEDIUM"
	RiskLow       RiskLevel = "LOW"
	RiskRecon     RiskLevel = "RECON"
	RiskPass      RiskLevel = "PASS"
	RiskNA        RiskLevel = "N/A"
)

// Valid reports whether r is a recognized risk level.
func (r RiskLevel) Valid() bool {
	switch r {
	case RiskIntrusion, RiskCritical, RiskHigh, RiskMedium, RiskLow, RiskRecon, RiskPass, RiskNA:
		return true
	default:
		return false
	}
}

// Urgent reports whether a finding of this level is one to act on at once.
func (r RiskLevel) Urgent() bool { return r == RiskIntrusion || r == RiskCritical }

// Weight returns a deterministic numeric ordering for severity tie-breaking.
func (r RiskLevel) Weight() int {
	switch r {
	case RiskIntrusion:
		return 8
	case RiskCritical:
		return 7
	case RiskHigh:
		return 6
	case RiskMedium:
		return 5
	case RiskLow:
		return 4
	case RiskRecon:
		return 3
	case RiskPass:
		return 2
	case RiskNA:
		return 1
	default:
		return 0
	}
}

// TerminalSymbol returns the terminal glyph.
func (r RiskLevel) TerminalSymbol() string {
	switch r {
	case RiskIntrusion:
		return " INTRUSION "
	case RiskCritical, RiskHigh:
		return "●"
	case RiskMedium, RiskLow, RiskRecon:
		return "○"
	case RiskPass:
		return "✓"
	case RiskNA:
		return "–"
	default:
		return "○"
	}
}

// ReachabilityLevel classifies deterministic network exposure.
type ReachabilityLevel string

const (
	ReachPublicVerified      ReachabilityLevel = "public_verified"
	ReachPublicInferred      ReachabilityLevel = "public_inferred"
	ReachInternalOnly        ReachabilityLevel = "internal_only"
	ReachLocalOnly           ReachabilityLevel = "local_only"
	ReachInstalledNotRunning ReachabilityLevel = "installed_not_running"
	ReachUnknown             ReachabilityLevel = "unknown"
)

// Valid reports whether l is a valid reachability level.
func (l ReachabilityLevel) Valid() bool {
	switch l {
	case ReachPublicVerified, ReachPublicInferred, ReachInternalOnly, ReachLocalOnly, ReachInstalledNotRunning, ReachUnknown:
		return true
	default:
		return false
	}
}

// IsPublic reports whether the asset is publicly reachable (verified or inferred).
func (l ReachabilityLevel) IsPublic() bool {
	return l == ReachPublicVerified || l == ReachPublicInferred
}

// RankWeight returns deterministic ordering weight for Module 1 priority sorting.
func (l ReachabilityLevel) RankWeight() int {
	switch l {
	case ReachPublicVerified:
		return 5
	case ReachPublicInferred:
		return 4
	case ReachInternalOnly:
		return 3
	case ReachLocalOnly:
		return 2
	case ReachInstalledNotRunning:
		return 1
	case ReachUnknown:
		return 0
	default:
		return 0
	}
}

// Reachability holds exposure level, verification status, and evidence sources.
type Reachability struct {
	Level    ReachabilityLevel `json:"level" yaml:"level"`
	Verified bool              `json:"verified" yaml:"verified"`
	Sources  []string          `json:"sources,omitempty" yaml:"sources,omitempty"`
	Detail   string            `json:"detail,omitempty" yaml:"detail,omitempty"`
}

// IsPublic reports whether this reachability classification represents internet exposure.
func (r Reachability) IsPublic() bool {
	return r.Level.IsPublic()
}

// AssetScope distinguishes host-layer findings from repository findings (only repository findings export to SARIF).
type AssetScope string

const (
	AssetScopeHost AssetScope = "host"
	AssetScopeRepo AssetScope = "repo"
)

// Valid reports whether s is host or repo.
func (s AssetScope) Valid() bool {
	return s == AssetScopeHost || s == AssetScopeRepo
}

// Asset identifies the inspected target resource associated with a Finding.
type Asset struct {
	Type     string     `json:"type" yaml:"type"`
	ID       string     `json:"id" yaml:"id"`
	Name     string     `json:"name" yaml:"name"`
	Host     string     `json:"host,omitempty" yaml:"host,omitempty"`
	Location string     `json:"location,omitempty" yaml:"location,omitempty"`
	Scope    AssetScope `json:"scope" yaml:"scope"`
}

// FindingStatus models the finding lifecycle.
type FindingStatus string

const (
	StatusNew         FindingStatus = "new"
	StatusNotified    FindingStatus = "notified"
	StatusTicketed    FindingStatus = "ticketed"
	StatusFixed       FindingStatus = "fixed"
	StatusRegressed   FindingStatus = "regressed"
	StatusAccepted    FindingStatus = "accepted"
	StatusAllowlisted FindingStatus = "allowlisted"
)

// Valid reports whether s is a recognized lifecycle state.
func (s FindingStatus) Valid() bool {
	switch s {
	case StatusNew, StatusNotified, StatusTicketed, StatusFixed, StatusRegressed, StatusAccepted, StatusAllowlisted:
		return true
	default:
		return false
	}
}

// IsActive reports whether the finding represents an unresolved, un-suppressed issue.
func (s FindingStatus) IsActive() bool {
	switch s {
	case StatusNew, StatusNotified, StatusTicketed, StatusRegressed:
		return true
	default:
		return false
	}
}

// IsSuppressed reports whether the user accepted or allowlisted the finding.
func (s FindingStatus) IsSuppressed() bool {
	return s == StatusAccepted || s == StatusAllowlisted
}

// ImpactLevel models potential blast radius for Module 1 step ④ ranking.
type ImpactLevel string

const (
	ImpactRootOrEscape      ImpactLevel = "root_or_escape"
	ImpactDataExposure      ImpactLevel = "data_exposure"
	ImpactServiceCompromise ImpactLevel = "service_compromise"
	ImpactLow               ImpactLevel = "low"
)

// RankWeight returns the deterministic priority weight for ImpactLevel.
func (i ImpactLevel) RankWeight() int {
	switch i {
	case ImpactRootOrEscape:
		return 4
	case ImpactDataExposure:
		return 3
	case ImpactServiceCompromise:
		return 2
	case ImpactLow:
		return 1
	default:
		return 0
	}
}

// VulnIntel holds vulnerability intelligence from OSV, distro advisories, CISA KEV, and EPSS.
type VulnIntel struct {
	ID               string      `json:"id" yaml:"id"`
	CVE              string      `json:"cve,omitempty" yaml:"cve,omitempty"`
	Aliases          []string    `json:"aliases,omitempty" yaml:"aliases,omitempty"`
	KEV              bool        `json:"kev" yaml:"kev"`
	EPSS             float64     `json:"epss" yaml:"epss"`
	CVSS             float64     `json:"cvss" yaml:"cvss"`
	Local            bool        `json:"local,omitempty" yaml:"local,omitempty"` // only somebody on the host can use it
	Impact           ImpactLevel `json:"impact" yaml:"impact"`
	Package          string      `json:"package,omitempty" yaml:"package,omitempty"`
	Ecosystem        string      `json:"ecosystem,omitempty" yaml:"ecosystem,omitempty"`
	InstalledVersion string      `json:"installed_version,omitempty" yaml:"installed_version,omitempty"`
	FixedVersion     string      `json:"fixed_version,omitempty" yaml:"fixed_version,omitempty"`
	DistroBackported bool        `json:"distro_backported,omitempty" yaml:"distro_backported,omitempty"`
	Published        time.Time   `json:"-" yaml:"-"`
}

// Finding represents a single deterministic security finding across KYUU modules.
type Finding struct {
	ID            string          `json:"id" yaml:"id"`
	Fingerprint   string          `json:"fingerprint" yaml:"fingerprint"`
	RuleID        string          `json:"rule_id" yaml:"rule_id"`
	Module        string          `json:"module" yaml:"module"`
	Title         string          `json:"title" yaml:"title"`
	Severity      RiskLevel       `json:"severity" yaml:"severity"`
	Impact        ImpactLevel     `json:"impact,omitempty" yaml:"impact,omitempty"`
	Asset         Asset           `json:"asset" yaml:"asset"`
	Reachability  Reachability    `json:"reachability" yaml:"reachability"`
	Vuln          *VulnIntel      `json:"vuln,omitempty" yaml:"vuln,omitempty"`
	Evidence      map[string]any  `json:"evidence,omitempty" yaml:"evidence,omitempty"`
	AttackPath    []string        `json:"attack_path,omitempty" yaml:"attack_path,omitempty"`
	HistoryDays   *int            `json:"history_days,omitempty" yaml:"history_days,omitempty"`
	Remediation   RemediationPlan `json:"remediation" yaml:"remediation"`
	Explanation   string          `json:"explanation,omitempty" yaml:"explanation,omitempty"`
	AIExplanation string          `json:"ai_explanation,omitempty" yaml:"ai_explanation,omitempty"`
	Status        FindingStatus   `json:"status" yaml:"status"`
	TicketURL     string          `json:"ticket_url,omitempty" yaml:"ticket_url,omitempty"`
	ExpiresAt     *time.Time      `json:"expires_at,omitempty" yaml:"expires_at,omitempty"`
	FirstSeenAt   time.Time       `json:"first_seen_at" yaml:"first_seen_at"`
	LastSeenAt    time.Time       `json:"last_seen_at" yaml:"last_seen_at"`
}

// ComputeFingerprint returns a deterministic 64-char hex SHA-256 digest over ruleID, assetID, and keyEvidence.
func ComputeFingerprint(ruleID, assetID, keyEvidence string) string {
	h := sha256.New()
	h.Write([]byte(ruleID))
	h.Write([]byte{0})
	h.Write([]byte(assetID))
	h.Write([]byte{0})
	h.Write([]byte(keyEvidence))
	return hex.EncodeToString(h.Sum(nil))
}

// EnsureFingerprint populates Fingerprint and ID if unset.
func (f *Finding) EnsureFingerprint(keyEvidence string) string {
	if f.Fingerprint == "" {
		if f.ID != "" && len(f.ID) >= 8 {
			f.Fingerprint = f.ID
		} else {
			f.Fingerprint = ComputeFingerprint(f.RuleID, f.Asset.ID, keyEvidence)
		}
	}
	if f.ID == "" {
		f.ID = f.Fingerprint
	}
	return f.Fingerprint
}

// ShortID returns the 8-character hex prefix (e.g. "7f3e2a91").
func (f Finding) ShortID() string {
	fp := f.Fingerprint
	if fp == "" {
		fp = f.ID
	}
	if fp == "" {
		fp = ComputeFingerprint(f.RuleID, f.Asset.ID, "")
	}
	if len(fp) > 8 {
		return fp[:8]
	}
	return fp
}

// IsKEV reports whether the finding is in CISA KEV.
func (f Finding) IsKEV() bool {
	return f.Vuln != nil && f.Vuln.KEV
}

// IsPublicKEV reports whether the finding is both in KEV and publicly reachable (verified or inferred).
func (f Finding) IsPublicKEV() bool {
	return f.IsKEV() && f.Reachability.IsPublic()
}

// EPSSScore returns the finding's EPSS probability in [0, 1], treating NaN/negative as 0.
func (f Finding) EPSSScore() float64 {
	if f.Vuln == nil || math.IsNaN(f.Vuln.EPSS) || f.Vuln.EPSS < 0 {
		return 0
	}
	return f.Vuln.EPSS
}

// CVSSScore returns the finding's CVSS base score, treating NaN/negative as 0.
func (f Finding) CVSSScore() float64 {
	if f.Vuln == nil || math.IsNaN(f.Vuln.CVSS) || f.Vuln.CVSS < 0 {
		return 0
	}
	return f.Vuln.CVSS
}

// EffectiveImpact resolves Impact from Finding.Impact or Finding.Vuln.Impact.
func (f Finding) EffectiveImpact() ImpactLevel {
	if f.Impact != "" {
		return f.Impact
	}
	if f.Vuln != nil && f.Vuln.Impact != "" {
		return f.Vuln.Impact
	}
	return ""
}

// SetEvidence sanitizes and assigns structured evidence so raw secrets are never retained.
func (f *Finding) SetEvidence(ev map[string]any) {
	f.Evidence = SanitizeEvidence(ev)
}

var (
	// High-confidence raw secret value patterns that must never appear in Evidence.
	secretValuePatterns = []*regexp.Regexp{
		regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`),
		regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`),
		regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`),
		regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`),
		regexp.MustCompile(`\bsk-(?:live|test|proj|ant)-[A-Za-z0-9_-]{16,}\b`),
		regexp.MustCompile(`\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b`),
		regexp.MustCompile(`\bsk-[A-Za-z0-9]{20,}\b`),
		regexp.MustCompile(`(?i)(?:[a-z0-9_.-]*_)?(?:password|passwd|secret|api_key|apikey|access_token|auth_token|private_key|secret_key|db_pass)\s*[:=]\s*['"]?[^\s'"\[]\S{3,}`),
	}

	uriWithCredsPattern = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^@\s/]+)(@)`)

	// A password as people write it in Chinese, Japanese and Korean. The first group is there when a word joins the two and
	// not a colon. Only ASCII is a value: what comes after a question or a remark about a password stays. The last group is a
	// word before the value, as in "password: root / x".
	writtenSecretPattern = regexp.MustCompile(`(?i)(?:(?:` + cjkSecretWords + `)\s*[:=]|(?:` + cjkSecretWords +
		`|password|passwd|secret|api[_ -]?key|access_token|auth_token|private_key|secret_key|db_pass)\s*(?:[：＝]|` +
		`((?:就|应该|應該|改|换|換|设|設|设置)?(?:是|为|為|成了?)|は|가|는|은)\s*[:：=＝]?))\s*["'“‘「『` + "`" + `]?((?:Bearer\s+|([\w.-]+(?:\s*[:=]\s+|\s*[：＝]\s*|\s+/\s+)["'“‘「『` + "`" + `]?))?[!-~]{4,})`)
	// Key types, fingerprints, hashes, lengths, paths of files and plain addresses say nothing that is secret. An address with
	// a query or with a part that could be a key can be one that resets a password.
	notASecretPattern = regexp.MustCompile(`^(?:SHA256:[A-Za-z0-9+/=]{20,}|ssh-(?:ed25519|rsa)|ed25519|(?i:sha-?(?:256|512)|bcrypt)|\d+[-~]\d+|(?:~|\.{1,2}|/(?:etc|home|root|var|opt|srv|usr|Users))/[\w./-]+|` +
		`(?:https?://|hxxps?\[://\])[\w.[\]-]+(?::\d+)?(?:/(?:[A-Za-z]?[a-z]{0,14}(?:[-_.][A-Za-z]?[a-z]{0,14})*|[\w.-]{1,5}))*)[,.;)"'*` + "`" + `]*$`)
	// "Reset the password: sudo passwd root" goes on with a command. The names of the second kind are used as passwords too.
	commandPattern = regexp.MustCompile(`^(?:(?:sudo|passwd|chpasswd|htpasswd|ssh-keygen|ssh-copy-id|ssh-add|mysqladmin|mysqldump|redis-cli|openssl|kubectl|systemctl)[ \t]+[A-Za-z./~$'"-]|` +
		`(?:mysql|psql|docker|kyuu|curl)[ \t]+-|docker[ \t]+(?:exec|run|compose)\b|kyuu[ \t]+(?:vault|serve|approve|backup|connect)\b)`)
	// "The key is GitHub's" names an owner.
	ownerNamePattern = regexp.MustCompile(`^[A-Za-z]+$`)
	ownsPattern      = regexp.MustCompile(`^\s*(?:\p{Han}{0,4}的|の|의)`)
)

const cjkSecretWords = `密码|密碼|口令|密钥|密鑰|金鑰|令牌|パスワード|アクセストークン|API\s?キー|비밀번호|비번|패스워드|암호|액세스\s?토큰|API\s?키`

var safeSecretKeys = map[string]bool{
	"secret_type":        true,
	"secret_kind":        true,
	"secret_hash":        true,
	"secret_fingerprint": true,
	"secret_age_days":    true,
	"secret_var":         true,
	"secret_key_name":    true,
	"key_fingerprint":    true,
	"pubkey_fingerprint": true,
	"public_key":         true,
	"ssh_public_key":     true,
	"fingerprint":        true,
	"token_id":           true,
	"decoy_token_id":     true,
	"token_type":         true,
	"password_auth":      true,
	"nopasswd":           true,
	"has_password":       true,
	"empty_password":     true,
}

var safeSecretSuffixes = []string{
	"_fingerprint", "_hash", "_sha256", "_type", "_kind",
	"_location", "_path", "_file", "_line", "_age_days",
	"_name", "_var", "_count", "_enabled", "_id",
}

var secretKeyWords = []string{
	"secret", "password", "passwd", "pwd",
	"private_key", "privkey", "api_key", "apikey",
	"access_key", "client_secret", "token", "credential",
	"plaintext", "raw_value",
}

// isSafeSecretMetadataKey returns true for metadata keys describing a secret without holding its value.
func isSafeSecretMetadataKey(lowerKey string) bool {
	if safeSecretKeys[lowerKey] {
		return true
	}
	for _, suf := range safeSecretSuffixes {
		if strings.HasSuffix(lowerKey, suf) {
			return true
		}
	}
	return false
}

// isForbiddenSecretValueKey reports whether a map key denotes a raw secret value field.
func isForbiddenSecretValueKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	if isSafeSecretMetadataKey(lower) {
		return false
	}
	for _, tok := range secretKeyWords {
		if lower == tok || strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func isAlreadyRedacted(s string) bool {
	trimmed := strings.TrimSpace(s)
	return trimmed == "" || strings.HasPrefix(trimmed, "[REDACTED")
}

// writtenSecrets returns where s has the values that writtenSecretPattern finds.
func writtenSecrets(s string) (at [][2]int) {
	if strings.IndexFunc(s, func(r rune) bool { return r >= utf8.RuneSelf }) < 0 { // as nearly every line of a log
		return nil
	}
	for _, m := range writtenSecretPattern.FindAllStringSubmatchIndex(s, -1) {
		joined, end := m[2] >= 0, m[5]
		if m[6] >= 0 && (notASecretPattern.MatchString(s[m[7]:end]) || commandPattern.MatchString(s[m[7]:])) { // "Linux: sudo passwd root"
			end = m[6] + len(strings.TrimRight(s[m[6]:m[7]], " \t\r\n：＝\"'“‘「『`"))
		}
		value := s[m[4]:end]
		if len(value) < 4 || strings.HasPrefix(value, "[REDACTED") || notASecretPattern.MatchString(value) || commandPattern.MatchString(s[m[4]:]) ||
			joined && (len(value) < 6 || ownerNamePattern.MatchString(value) && ownsPattern.MatchString(s[end:])) {
			continue
		}
		at = append(at, [2]int{m[4], end})
	}
	return at
}

func containsRawSecretPattern(s string) bool {
	if isAlreadyRedacted(s) {
		return false
	}
	if len(writtenSecrets(s)) > 0 {
		return true
	}
	if m := uriWithCredsPattern.FindStringSubmatch(s); len(m) == 4 && !strings.HasPrefix(m[2], "[REDACTED") {
		return true
	}
	for _, re := range secretValuePatterns {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

func shortValueHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

// RedactSecrets takes the passwords and keys out of a text that a person or a program wrote.
func RedactSecrets(s string) string { return redactSecretPatternsInString(s) }

func redactSecretPatternsInString(s string) string {
	if isAlreadyRedacted(s) {
		return s
	}
	out := uriWithCredsPattern.ReplaceAllStringFunc(s, func(match string) string {
		parts := uriWithCredsPattern.FindStringSubmatch(match)
		if len(parts) == 4 && !strings.HasPrefix(parts[2], "[REDACTED") {
			return parts[1] + "[REDACTED:sha256:" + shortValueHash(parts[2]) + "]" + parts[3]
		}
		return match
	})
	at := writtenSecrets(out)
	for i := len(at) - 1; i >= 0; i-- { // without a hash, from which a short password could be guessed
		out = out[:at[i][0]] + "[REDACTED]" + out[at[i][1]:]
	}
	for _, re := range secretValuePatterns {
		if re.MatchString(out) {
			return "[REDACTED:sha256:" + shortValueHash(s) + "]"
		}
	}
	return out
}

// ValidateEvidence checks that evidence contains zero raw secret keys or secret value patterns.
func ValidateEvidence(evidence map[string]any) error {
	if len(evidence) == 0 {
		return nil
	}
	return validateEvidenceMap(evidence)
}

func validateEvidenceMap(m map[string]any) error {
	for k, v := range m {
		if isForbiddenSecretValueKey(k) {
			switch tv := v.(type) {
			case nil:
			case string:
				if !isAlreadyRedacted(tv) {
					return fmt.Errorf("%w: forbidden key %q", ErrPlaintextSecretInEvidence, k)
				}
			default:
				return fmt.Errorf("%w: forbidden key %q", ErrPlaintextSecretInEvidence, k)
			}
		}
		if err := validateEvidenceValue(k, v); err != nil {
			return err
		}
	}
	return nil
}

func validateEvidenceValue(key string, v any) error {
	switch tv := v.(type) {
	case nil, bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return nil
	case string:
		if containsRawSecretPattern(tv) {
			return fmt.Errorf("%w: secret pattern detected in field %q", ErrPlaintextSecretInEvidence, key)
		}
	case map[string]any:
		return validateEvidenceMap(tv)
	case map[string]string:
		converted := make(map[string]any, len(tv))
		for mk, mv := range tv {
			converted[mk] = mv
		}
		return validateEvidenceMap(converted)
	case []any:
		for _, item := range tv {
			if err := validateEvidenceValue(key, item); err != nil {
				return err
			}
		}
	case []string:
		for _, item := range tv {
			if containsRawSecretPattern(item) {
				return fmt.Errorf("%w: secret pattern detected in slice %q", ErrPlaintextSecretInEvidence, key)
			}
		}
	case []map[string]any:
		for _, item := range tv {
			if err := validateEvidenceMap(item); err != nil {
				return err
			}
		}
	case []map[string]string:
		for _, item := range tv {
			converted := make(map[string]any, len(item))
			for mk, mv := range item {
				converted[mk] = mv
			}
			if err := validateEvidenceMap(converted); err != nil {
				return err
			}
		}
	default:
		normalized, err := normalizeEvidenceJSONValue(tv)
		if err != nil {
			return fmt.Errorf("core: evidence field %q is not JSON-serializable: %w", key, err)
		}
		return validateEvidenceValue(key, normalized)
	}
	return nil
}

// normalizeEvidenceJSONValue converts arbitrary typed evidence containers (for example
// http.Header, map[string][]string, or struct values) into the same generic JSON shape
// that persistence and exporters will emit. This prevents typed Go containers from
// bypassing recursive secret validation and redaction.
func normalizeEvidenceJSONValue(v any) (any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var normalized any
	if err := json.Unmarshal(raw, &normalized); err != nil {
		return nil, err
	}
	return normalized, nil
}

// SanitizeEvidence returns a deep-sanitized copy of evidence where any raw secret key or
// detected secret value is replaced with a deterministic "[REDACTED:sha256:<16hex>]" marker.
func SanitizeEvidence(evidence map[string]any) map[string]any {
	if evidence == nil {
		return nil
	}
	out := make(map[string]any, len(evidence))
	for k, v := range evidence {
		if isForbiddenSecretValueKey(k) {
			switch tv := v.(type) {
			case nil:
				continue
			case string:
				if isAlreadyRedacted(tv) {
					out[k] = tv
				} else {
					out[k] = "[REDACTED:sha256:" + shortValueHash(tv) + "]"
				}
			default:
				raw, _ := json.Marshal(tv)
				out[k] = "[REDACTED:sha256:" + shortValueHash(string(raw)) + "]"
			}
			continue
		}
		out[k] = sanitizeEvidenceValue(v)
	}
	return out
}

func sanitizeEvidenceValue(v any) any {
	switch tv := v.(type) {
	case nil, bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return v
	case string:
		return redactSecretPatternsInString(tv)
	case map[string]any:
		return SanitizeEvidence(tv)
	case map[string]string:
		m := make(map[string]any, len(tv))
		for mk, mv := range tv {
			m[mk] = mv
		}
		return SanitizeEvidence(m)
	case []any:
		res := make([]any, len(tv))
		for i, item := range tv {
			res[i] = sanitizeEvidenceValue(item)
		}
		return res
	case []string:
		res := make([]string, len(tv))
		for i, item := range tv {
			res[i] = redactSecretPatternsInString(item)
		}
		return res
	case []map[string]any:
		res := make([]any, len(tv))
		for i, item := range tv {
			res[i] = SanitizeEvidence(item)
		}
		return res
	case []map[string]string:
		res := make([]any, len(tv))
		for i, item := range tv {
			converted := make(map[string]any, len(item))
			for mk, mv := range item {
				converted[mk] = mv
			}
			res[i] = SanitizeEvidence(converted)
		}
		return res
	default:
		normalized, err := normalizeEvidenceJSONValue(tv)
		if err != nil {
			return "[REDACTED:unserializable_evidence]"
		}
		return sanitizeEvidenceValue(normalized)
	}
}

// Canonical Fact.Kind constants for L0 AI recon surface probes and for the web servers that run on a host.
const (
	FactKindL0TLSIPCertLeak   = "l0.tls_ip_cert_leak"
	FactKindL0AIReconMetadata = "l0.ai_recon_metadata"
	FactKindHostWebServer     = "host.web_server"
)

// Fact represents a structured read-only observation emitted by a Collector.
type Fact struct {
	ID          string         `json:"id" yaml:"id"`
	Collector   string         `json:"collector" yaml:"collector"`
	TargetID    string         `json:"target_id" yaml:"target_id"`
	Kind        string         `json:"kind" yaml:"kind"`
	Key         string         `json:"key" yaml:"key"`
	Data        map[string]any `json:"data,omitempty" yaml:"data,omitempty"`
	ContentHash string         `json:"content_hash" yaml:"content_hash"`
	CollectedAt time.Time      `json:"collected_at" yaml:"collected_at"`
}

// ComputeContentHash computes a deterministic SHA-256 hash over kind, key, and canonical JSON data.
func ComputeContentHash(kind, key string, data map[string]any) string {
	sanitized := SanitizeEvidence(data)
	canonical, _ := json.Marshal(sanitized)
	h := sha256.New()
	h.Write([]byte(kind))
	h.Write([]byte{0})
	h.Write([]byte(key))
	h.Write([]byte{0})
	h.Write(canonical)
	return hex.EncodeToString(h.Sum(nil))
}

// NewFact constructs a sanitized Fact with deterministic ID and ContentHash.
func NewFact(collector, targetID, kind, key string, data map[string]any) Fact {
	sanitized := SanitizeEvidence(data)
	idHash := ComputeFingerprint(collector+":"+targetID, kind, key)
	return Fact{
		ID:          idHash,
		Collector:   collector,
		TargetID:    targetID,
		Kind:        kind,
		Key:         key,
		Data:        sanitized,
		ContentHash: ComputeContentHash(kind, key, sanitized),
		CollectedAt: time.Now().UTC(),
	}
}

// ZeroTrustLawID enumerates the 6 Zero Trust laws.
type ZeroTrustLawID string

const (
	LawZT01 ZeroTrustLawID = "ZT-01"
	LawZT02 ZeroTrustLawID = "ZT-02"
	LawZT03 ZeroTrustLawID = "ZT-03"
	LawZT04 ZeroTrustLawID = "ZT-04"
	LawZT05 ZeroTrustLawID = "ZT-05"
	LawZT06 ZeroTrustLawID = "ZT-06"

	TotalZeroTrustLaws = 6
)

// ZeroTrustStatus models per-law assessment outcomes.
type ZeroTrustStatus string

const (
	ZTPass        ZeroTrustStatus = "pass"
	ZTPartial     ZeroTrustStatus = "partial"
	ZTFail        ZeroTrustStatus = "fail"
	ZTNotAssessed ZeroTrustStatus = "not_assessed"
)

// Valid reports whether s is a valid Zero Trust assessment status.
func (s ZeroTrustStatus) Valid() bool {
	switch s {
	case ZTPass, ZTPartial, ZTFail, ZTNotAssessed:
		return true
	default:
		return false
	}
}

// ZeroTrustLawAssessment records the evaluation outcome for one of ZT-01..ZT-06.
type ZeroTrustLawAssessment struct {
	ID         ZeroTrustLawID  `json:"id" yaml:"id"`
	Name       string          `json:"name" yaml:"name"`
	Status     ZeroTrustStatus `json:"status" yaml:"status"`
	Score      *int            `json:"score,omitempty" yaml:"score,omitempty"`
	FindingIDs []string        `json:"finding_ids,omitempty" yaml:"finding_ids,omitempty"`
	Summary    string          `json:"summary,omitempty" yaml:"summary,omitempty"`
}

// ResolvedScore returns the 0..100 points contributed by an assessed law.
func (a ZeroTrustLawAssessment) ResolvedScore() int {
	if a.Status == ZTNotAssessed || a.Status == "" {
		return 0
	}
	if a.Score != nil {
		s := *a.Score
		if s < 0 {
			return 0
		}
		if s > 100 {
			return 100
		}
		return s
	}
	switch a.Status {
	case ZTPass:
		return 100
	case ZTPartial:
		return 50
	case ZTFail:
		return 0
	default:
		return 0
	}
}

// ZeroTrustScore holds the overall Module 4 score and mandatory coverage ratio (e.g. 55/100 · 3/6).
type ZeroTrustScore struct {
	Score         int                      `json:"score" yaml:"score"`
	HasScore      bool                     `json:"has_score" yaml:"has_score"`
	AssessedCount int                      `json:"assessed_count" yaml:"assessed_count"`
	TotalLaws     int                      `json:"total_laws" yaml:"total_laws"`
	Laws          []ZeroTrustLawAssessment `json:"laws" yaml:"laws"`
}

// Summary formats the score paired with assessed coverage (e.g. "55/100 · 3/6").
func (z ZeroTrustScore) Summary() string {
	total := z.TotalLaws
	if total <= 0 {
		total = TotalZeroTrustLaws
	}
	if !z.HasScore || z.AssessedCount == 0 {
		return fmt.Sprintf("N/A · 0/%d", total)
	}
	return fmt.Sprintf("%d/100 · %d/%d", z.Score, z.AssessedCount, total)
}

// DefaultZeroTrustLaws returns the canonical 6 laws initialized to not_assessed.
func DefaultZeroTrustLaws() []ZeroTrustLawAssessment {
	return []ZeroTrustLawAssessment{
		{ID: LawZT01, Name: "Static passwords and long-lived keys", Status: ZTNotAssessed},
		{ID: LawZT02, Name: "Public management plane exposure", Status: ZTNotAssessed},
		{ID: LawZT03, Name: "Privileged account MFA coverage", Status: ZTNotAssessed},
		{ID: LawZT04, Name: "East-west default trust", Status: ZTNotAssessed},
		{ID: LawZT05, Name: "Session and endpoint authentication", Status: ZTNotAssessed},
		{ID: LawZT06, Name: "Container and runtime least privilege", Status: ZTNotAssessed},
	}
}

// CalculateZeroTrustScore deterministically computes the Zero Trust score across ONLY assessed laws
// (excluding not_assessed from the denominator) and always pairs it with AssessedCount / 6.
func CalculateZeroTrustScore(assessments []ZeroTrustLawAssessment) ZeroTrustScore {
	canonical := DefaultZeroTrustLaws()
	indexByID := make(map[ZeroTrustLawID]int, len(canonical))
	for i, law := range canonical {
		indexByID[law.ID] = i
	}

	for _, in := range assessments {
		idx, ok := indexByID[in.ID]
		if !ok {
			continue
		}
		merged := in
		if merged.Name == "" {
			merged.Name = canonical[idx].Name
		}
		if !merged.Status.Valid() {
			merged.Status = ZTNotAssessed
		}
		if merged.Status == ZTNotAssessed {
			merged.Score = nil
		} else {
			resolved := merged.ResolvedScore()
			merged.Score = &resolved
		}
		canonical[idx] = merged
	}

	totalPoints := 0
	assessedCount := 0
	for _, law := range canonical {
		if law.Status == ZTNotAssessed {
			continue
		}
		assessedCount++
		totalPoints += law.ResolvedScore()
	}

	if assessedCount == 0 {
		return ZeroTrustScore{
			Score:         0,
			HasScore:      false,
			AssessedCount: 0,
			TotalLaws:     TotalZeroTrustLaws,
			Laws:          canonical,
		}
	}

	avg := int(math.Round(float64(totalPoints) / float64(assessedCount)))
	if avg < 0 {
		avg = 0
	}
	if avg > 100 {
		avg = 100
	}

	return ZeroTrustScore{
		Score:         avg,
		HasScore:      true,
		AssessedCount: assessedCount,
		TotalLaws:     TotalZeroTrustLaws,
		Laws:          canonical,
	}
}

// TrapTier differentiates high-confidence internal intrusion canaries from external recon decoys.
type TrapTier string

const (
	TrapTierInternal TrapTier = "internal"
	TrapTierExternal TrapTier = "external"
)

// Valid reports whether t is internal or external.
func (t TrapTier) Valid() bool {
	return t == TrapTierInternal || t == TrapTierExternal
}

// TrapCandidate represents a smart placement recommendation generated from audit findings.
type TrapCandidate struct {
	ID              string   `json:"id" yaml:"id"`
	PluginID        string   `json:"plugin_id" yaml:"plugin_id"`
	Tier            TrapTier `json:"tier" yaml:"tier"`
	TargetID        string   `json:"target_id" yaml:"target_id"`
	Host            string   `json:"host" yaml:"host"`
	Location        string   `json:"location" yaml:"location"`
	Reason          string   `json:"reason" yaml:"reason"`
	AIReason        string   `json:"ai_reason,omitempty" yaml:"ai_reason,omitempty"`
	RelatedFindings []string `json:"related_findings,omitempty" yaml:"related_findings,omitempty"`
	Priority        int      `json:"priority" yaml:"priority"`
	// Platform is PlatformWindows for a Windows host and empty for a POSIX host.
	Platform string `json:"platform,omitempty" yaml:"platform,omitempty"`
	// OwnerSID is the Windows account granted access to the decoy besides SYSTEM and Administrators.
	OwnerSID string `json:"owner_sid,omitempty" yaml:"owner_sid,omitempty"`
}

// TrapSpec provides parameters to issue a decoy artifact.
type TrapSpec struct {
	PluginID      string            `json:"plugin_id" yaml:"plugin_id"`
	Tier          TrapTier          `json:"tier" yaml:"tier"`
	TargetID      string            `json:"target_id" yaml:"target_id"`
	Host          string            `json:"host" yaml:"host"`
	Location      string            `json:"location" yaml:"location"`
	CallbackURL   string            `json:"callback_url" yaml:"callback_url"`
	HMACSecretRef string            `json:"hmac_secret_ref,omitempty" yaml:"hmac_secret_ref,omitempty"`
	Params        map[string]string `json:"params,omitempty" yaml:"params,omitempty"`
	// Platform is PlatformWindows for a Windows host and empty for a POSIX host.
	Platform string `json:"platform,omitempty" yaml:"platform,omitempty"`
	// OwnerSID is the Windows account granted access to the decoy besides SYSTEM and Administrators.
	OwnerSID string `json:"owner_sid,omitempty" yaml:"owner_sid,omitempty"`
}

// IssuedTrap records metadata for a generated decoy (persisted in SQLite).
type IssuedTrap struct {
	ID             string            `json:"id" yaml:"id"`
	TokenID        string            `json:"token_id" yaml:"token_id"`
	PluginID       string            `json:"plugin_id" yaml:"plugin_id"`
	Tier           TrapTier          `json:"tier" yaml:"tier"`
	TargetID       string            `json:"target_id" yaml:"target_id"`
	Host           string            `json:"host" yaml:"host"`
	Location       string            `json:"location" yaml:"location"`
	CallbackURL    string            `json:"callback_url,omitempty" yaml:"callback_url,omitempty"`
	DefangedURL    string            `json:"defanged_url,omitempty" yaml:"defanged_url,omitempty"`
	CredentialHint string            `json:"credential_hint,omitempty" yaml:"credential_hint,omitempty"`
	Active         bool              `json:"active" yaml:"active"`
	Metadata       map[string]string `json:"metadata,omitempty" yaml:"metadata,omitempty"`
	CreatedAt      time.Time         `json:"created_at" yaml:"created_at"`
}

// TrapBundleFile represents a single decoy or config snippet inside a deployment bundle.
type TrapBundleFile struct {
	Path    string `json:"path" yaml:"path"`
	Mode    string `json:"mode" yaml:"mode"`
	Content string `json:"content" yaml:"content"`
	// OwnerSID is the Windows account granted access to the file besides SYSTEM and Administrators.
	OwnerSID string `json:"owner_sid,omitempty" yaml:"owner_sid,omitempty"`
}

// TrapBundle packages decoy files, human-executed deploy/rollback scripts, and diff preview.
// When its traps span more than one host, Hosts holds each host's files, scripts, and preview;
// DeployScript, RollbackScript, and DiffPreview are then empty, and Files lists the files of every host.
// Platform is PlatformWindows when the scripts are PowerShell (deploy.ps1, rollback.ps1) and empty for sh.
type TrapBundle struct {
	ID             string           `json:"id" yaml:"id"`
	Traps          []IssuedTrap     `json:"traps" yaml:"traps"`
	Files          []TrapBundleFile `json:"files" yaml:"files"`
	DeployScript   string           `json:"deploy_script" yaml:"deploy_script"`
	RollbackScript string           `json:"rollback_script" yaml:"rollback_script"`
	DiffPreview    string           `json:"diff_preview" yaml:"diff_preview"`
	CreatedAt      time.Time        `json:"created_at" yaml:"created_at"`
	Hosts          []TrapBundleHost `json:"hosts,omitempty" yaml:"hosts,omitempty"`
	Platform       string           `json:"platform,omitempty" yaml:"platform,omitempty"`
}

// TrapBundleHost is one host's part of a TrapBundle whose traps span more than one host.
type TrapBundleHost struct {
	// ID is the traps' TargetID, or their Host when TargetID is empty. It also names the host's bundle subdirectory.
	ID             string           `json:"id" yaml:"id"`
	TrapIDs        []string         `json:"trap_ids" yaml:"trap_ids"`
	Files          []TrapBundleFile `json:"files" yaml:"files"`
	DeployScript   string           `json:"deploy_script" yaml:"deploy_script"`
	RollbackScript string           `json:"rollback_script" yaml:"rollback_script"`
	DiffPreview    string           `json:"diff_preview" yaml:"diff_preview"`
	// Platform is PlatformWindows when the host's scripts are PowerShell and empty for sh.
	Platform string `json:"platform,omitempty" yaml:"platform,omitempty"`
}

// TrapEventKind classifies a canary trigger for false-positive suppression and routing.
type TrapEventKind string

const (
	TrapEventIntrusion  TrapEventKind = "intrusion"
	TrapEventRecon      TrapEventKind = "recon"
	TrapEventPublicLeak TrapEventKind = "public_scanner_leak"
	TrapEventSelfTest   TrapEventKind = "self_test"
)

// TrapEventExternalValueUsed records a later use of a value served on an external decoy route.
// It is actor intel for the RECON digest and never an intrusion: the value was public.
const TrapEventExternalValueUsed TrapEventKind = "external_value_used"

// TrapTriggerEvent captures a canary callback event with attacker fields sanitized as untrusted data.
type TrapTriggerEvent struct {
	ID             string            `json:"id" yaml:"id"`
	TrapID         string            `json:"trap_id" yaml:"trap_id"`
	TokenID        string            `json:"token_id" yaml:"token_id"`
	Tier           TrapTier          `json:"tier" yaml:"tier"`
	Kind           TrapEventKind     `json:"kind" yaml:"kind"`
	Host           string            `json:"host,omitempty" yaml:"host,omitempty"`
	SourceIP       string            `json:"source_ip" yaml:"source_ip"`
	SourceVerified bool              `json:"source_verified,omitempty" yaml:"source_verified,omitempty"` // SourceIP is the TCP peer, or signed by the Worker or route proxy, or the caller address from an authenticated webhook
	ASN            string            `json:"asn,omitempty" yaml:"asn,omitempty"`
	Country        string            `json:"country,omitempty" yaml:"country,omitempty"`
	UserAgent      string            `json:"user_agent,omitempty" yaml:"user_agent,omitempty"`
	CredentialUsed string            `json:"credential_used,omitempty" yaml:"credential_used,omitempty"`
	RoutePath      string            `json:"route_path,omitempty" yaml:"route_path,omitempty"`
	RequestSummary string            `json:"request_summary,omitempty" yaml:"request_summary,omitempty"`
	SelfTest       bool              `json:"self_test,omitempty" yaml:"self_test,omitempty"`
	PublicScanner  bool              `json:"public_scanner,omitempty" yaml:"public_scanner,omitempty"`
	Headers        map[string]string `json:"headers,omitempty" yaml:"headers,omitempty"`
	TriggeredAt    time.Time         `json:"triggered_at" yaml:"triggered_at"`
}

// IntrusionAlert represents an immediate high-confidence internal canary alert.
type IntrusionAlert struct {
	ID                string           `json:"id" yaml:"id"`
	Severity          RiskLevel        `json:"severity" yaml:"severity"`
	Title             string           `json:"title" yaml:"title"`
	Trap              IssuedTrap       `json:"trap" yaml:"trap"`
	Event             TrapTriggerEvent `json:"event" yaml:"event"`
	IntelBrief        string           `json:"intel_brief" yaml:"intel_brief"`
	AIIntelBrief      string           `json:"ai_intel_brief,omitempty" yaml:"ai_intel_brief,omitempty"`
	ResponseChecklist []string         `json:"response_checklist" yaml:"response_checklist"`
	CreatedAt         time.Time        `json:"created_at" yaml:"created_at"`
}

// ReconASNStat aggregates external decoy hits by source ASN for daily recon digests.
type ReconASNStat struct {
	ASN           string `json:"asn" yaml:"asn"`
	Hits          int    `json:"hits" yaml:"hits"`
	TopPath       string `json:"top_path" yaml:"top_path"`
	UniqueIPs     int    `json:"unique_ips" yaml:"unique_ips"`
	PrevWeekDelta int    `json:"prev_week_delta" yaml:"prev_week_delta"`
}

// ReconDigest aggregates external decoy hits into a daily summary without firing intrusion alerts.
type ReconDigest struct {
	ID          string         `json:"id" yaml:"id"`
	Severity    RiskLevel      `json:"severity" yaml:"severity"`
	WindowStart time.Time      `json:"window_start" yaml:"window_start"`
	WindowEnd   time.Time      `json:"window_end" yaml:"window_end"`
	TotalHits   int            `json:"total_hits" yaml:"total_hits"`
	TopPaths    map[string]int `json:"top_paths,omitempty" yaml:"top_paths,omitempty"`
	ByASN       []ReconASNStat `json:"by_asn,omitempty" yaml:"by_asn,omitempty"`
	ValueUses   []ValueUseStat `json:"value_uses,omitempty" yaml:"value_uses,omitempty"`
}

// ValueUseStat records a later use of a value served on an external decoy route: which network read it,
// which network used it, and when. Networks are /24 for IPv4 and /48 for IPv6. Depth counts the decoy
// hops between the route read and the value: 0 for a value in the route body, 1 for the backup link
// listed in a backup index, 2 for the key inside the backup archive.
type ValueUseStat struct {
	Host        string    `json:"host,omitempty" yaml:"host,omitempty"`
	Route       string    `json:"route" yaml:"route"`
	ValueKind   string    `json:"value_kind" yaml:"value_kind"`
	Depth       int       `json:"depth" yaml:"depth"`
	ReadNetwork string    `json:"read_network" yaml:"read_network"`
	UseNetwork  string    `json:"use_network" yaml:"use_network"`
	SameNetwork bool      `json:"same_network" yaml:"same_network"`
	UseNetworks int       `json:"use_networks" yaml:"use_networks"`
	ReadAt      time.Time `json:"read_at,omitempty" yaml:"read_at,omitempty"`
	UsedAt      time.Time `json:"used_at" yaml:"used_at"`
}

// AuditReport bundles the deterministic findings, Top-5 push selection, Zero Trust score, and trap candidates.
type AuditReport struct {
	ID               string           `json:"id" yaml:"id"`
	GeneratedAt      time.Time        `json:"generated_at" yaml:"generated_at"`
	TargetsScanned   int              `json:"targets_scanned" yaml:"targets_scanned"`
	TargetIDs        []string         `json:"target_ids,omitempty" yaml:"target_ids,omitempty"`
	ZeroTrust        ZeroTrustScore   `json:"zero_trust" yaml:"zero_trust"`
	Findings         []Finding        `json:"findings" yaml:"findings"`
	PushFindings     []Finding        `json:"push_findings" yaml:"push_findings"`
	RemainingCount   int              `json:"remaining_count" yaml:"remaining_count"`
	ActiveIntrusions []IntrusionAlert `json:"active_intrusions,omitempty" yaml:"active_intrusions,omitempty"`
	TrapCandidates   []TrapCandidate  `json:"trap_candidates,omitempty" yaml:"trap_candidates,omitempty"`
	LLMUsed          bool             `json:"llm_used" yaml:"llm_used"`
	// IntelUpdatedAt is when vulnerability intelligence was last refreshed (seed build or sync).
	IntelUpdatedAt time.Time `json:"intel_updated_at,omitempty" yaml:"intel_updated_at,omitempty"`
	// FailedSources lists the sources that could not be collected; the report covers the rest.
	FailedSources []SourceFailure `json:"failed_sources,omitempty" yaml:"failed_sources,omitempty"`
	// Unread lists the parts of collected hosts that were not read.
	Unread []UnreadPart `json:"unread,omitempty" yaml:"unread,omitempty"`
}

// DefangURL neutralizes HTTP(S) URLs so chat link previewers never accidentally trigger decoys.
// DefangURL is strictly idempotent: passing an already-defanged URL returns it unchanged without double-bracketing.
func DefangURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	lower := strings.ToLower(trimmed)
	if strings.Contains(trimmed, "[://]") && !strings.Contains(lower, "http://") && !strings.Contains(lower, "https://") {
		return strings.ReplaceAll(trimmed, "[[.]]", "[.]")
	}
	u, err := url.Parse(trimmed)
	if err == nil && u.Host != "" {
		scheme := strings.Replace(strings.ToLower(u.Scheme), "http", "hxxp", 1)
		host := strings.ReplaceAll(u.Host, "[.]", ".")
		host = strings.ReplaceAll(host, ".", "[.]")
		rest := u.EscapedPath()
		if u.RawQuery != "" {
			rest += "?" + u.RawQuery
		}
		return scheme + "[://]" + host + rest
	}
	out := strings.ReplaceAll(trimmed, "https://", "hxxps[://]")
	out = strings.ReplaceAll(out, "HTTPS://", "hxxps[://]")
	out = strings.ReplaceAll(out, "http://", "hxxp[://]")
	out = strings.ReplaceAll(out, "HTTP://", "hxxp[://]")
	out = strings.ReplaceAll(out, "[.]", ".")
	out = strings.ReplaceAll(out, ".", "[.]")
	return out
}

// SanitizeUntrustedText truncates and escapes control/formatting characters in attacker-controlled strings.
func SanitizeUntrustedText(s string, maxLen int) string {
	if maxLen <= 0 {
		maxLen = 200
	}
	var b strings.Builder
	count := 0
	truncated := false
	for _, r := range s {
		if count >= maxLen {
			truncated = true
			break
		}
		switch {
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '`':
			b.WriteString(`\'`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			b.WriteRune(r)
		}
		count++
	}
	if truncated {
		b.WriteString("...")
	}
	return b.String()
}
