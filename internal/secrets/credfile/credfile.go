// Package credfile finds well-known credential files on a host (cloud CLIs, AI coding
// tools, MCP configs, kubeconfigs, git credential stores, SSH keys and LLM gateway
// configs) and describes them as metadata only: path, owner, mode, age, key names and
// truncated SHA-256 fingerprints. Secret values never leave the analyzer.
//
// The same analysis exists twice: in Go (Discover, Analyze) for local and fixture
// targets, and in POSIX sh/awk inside scripts/kyuu-readonly-collect.sh for SSH targets,
// which prints the "credential_files" section read by ParseRecords. Both produce the
// same FileRecord values for the same files; parity tests in internal/secrets run the
// script against a fixture tree and compare.
package credfile

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	// FactKindCredentialFile is emitted once per discovered credential file.
	FactKindCredentialFile = "secret.credential_file"
	// SectionName is the collector output section produced by kyuu-readonly-collect.sh.
	SectionName = "credential_files"

	// MaxParseBytes bounds how much of a file is read and parsed (same as CRED_MAX in the script).
	MaxParseBytes = 4 << 20
	// MaxEntriesPerFile bounds candidate entries per file (same as MAXE in the script).
	MaxEntriesPerFile = 64
	// MaxFiles bounds credential files per host (same as CRED_NF limit in the script).
	MaxFiles = 256
	// MaxHomes bounds scanned home directories per host.
	MaxHomes = 256
	// MaxKeyNameLen bounds a key path (same as MAXK in the script).
	MaxKeyNameLen = 160
	// MaxComponentLen bounds one key path component.
	MaxComponentLen = 64
	// FingerprintHexLen is the number of SHA-256 hex digits kept in a fingerprint.
	FingerprintHexLen = 16
	maxPathLen        = 1024
)

// File classes.
const (
	ClassClaudeCode     = "claude_code"
	ClassClaudeConfig   = "claude_config"
	ClassCodexCLI       = "codex_cli"
	ClassMCPConfig      = "mcp_config"
	ClassGcloudADC      = "gcloud_adc"
	ClassAWSCLI         = "aws_cli"
	ClassAzureCLI       = "azure_cli"
	ClassOCICLI         = "oci_cli"
	ClassOCIAPIKey      = "oci_api_key"
	ClassKubeconfig     = "kubeconfig"
	ClassGitCredentials = "git_credentials"
	ClassSSHPrivateKey  = "ssh_private_key"
	ClassLLMGateway     = "llm_gateway_config"
	// The files of applications, see appfile.go.
	ClassDotenv      = "dotenv"
	ClassComposeFile = "compose_file"
)

// Parse modes.
const (
	ModeJSON    = "json"
	ModeKV      = "kv"
	ModeGitCred = "gitcred"
	ModePEM     = "pem"
)

// Entry statuses.
const (
	StatusInline    = "inline"
	StatusRef       = "ref"
	StatusEncrypted = "encrypted"
)

// Value kinds describe the shape of an inline value without keeping it.
const (
	ValueURIUserinfo = "uri_pw"
	ValuePEM         = "pem"
	ValueSK          = "sk"
	ValueGitHub      = "github"
	ValueSlack       = "slack"
	ValueAWSKeyID    = "aws_akid"
	ValueGoogleAPI   = "google_api"
	ValueJWT         = "jwt"
	ValueOther       = "other"
)

// Secret kinds introduced for credential files (existing kinds are reused where they fit).
const (
	KindCloudCredential      = "cloud_credential"
	KindKubernetesCredential = "kubernetes_credential"
	KindGitCredential        = "git_credential"
	KindAIOAuthToken         = "ai_oauth_token"
	KindLLMGatewayMasterKey  = "llm_gateway_master_key"

	kindAIAPIKey              = "ai_api_key"
	kindAWSSecretKey          = "aws_secret_key"
	kindAWSAccessKey          = "aws_access_key"
	kindGitHubToken           = "github_token"
	kindSlackToken            = "slack_token"
	kindPEMPrivateKey         = "pem_private_key"
	kindDatabaseConnectionURI = "database_connection_uri"
	kindDatabasePassword      = "database_password"
	kindLongLivedJWTSecret    = "long_lived_jwt_secret"
	kindStripeAPIKey          = "stripe_api_key"
	kindLongLivedAPIToken     = "long_lived_api_token"
)

var keyPathRe = regexp.MustCompile(`[^A-Za-z0-9_.@/:\[\]-]+`)

var knownClasses = map[string]bool{
	ClassClaudeCode: true, ClassClaudeConfig: true, ClassCodexCLI: true, ClassMCPConfig: true,
	ClassGcloudADC: true, ClassAWSCLI: true, ClassAzureCLI: true, ClassOCICLI: true,
	ClassOCIAPIKey: true, ClassKubeconfig: true, ClassGitCredentials: true,
	ClassSSHPrivateKey: true, ClassLLMGateway: true,
	ClassDotenv: true, ClassComposeFile: true,
}

var knownValueKinds = map[string]bool{
	ValueURIUserinfo: true, ValuePEM: true, ValueSK: true, ValueGitHub: true, ValueSlack: true,
	ValueAWSKeyID: true, ValueGoogleAPI: true, ValueJWT: true, ValueOther: true,
}

// IsKnownClass reports whether class is a credential file class produced by this package.
func IsKnownClass(class string) bool { return knownClasses[class] }

// Entry describes one secret-bearing key in a credential file. It never holds the value.
type Entry struct {
	KeyName     string
	Line        int
	Status      string // inline, ref, encrypted
	ValueKind   string // empty for references
	Fingerprint string // "sha256:<16 hex>" of the value, empty for references
}

// DirInfo is the owner and mode of a directory on the path to a credential file.
type DirInfo struct {
	Path string
	Mode string // 4-digit octal, e.g. "0750"
	UID  int
	GID  int
}

// FileRecord is the metadata of one credential file.
type FileRecord struct {
	Path      string
	Class     string
	HomeUser  string
	Mode      string // 4-digit octal permission bits
	UID       int
	GID       int
	Size      int64
	MTimeUnix int64
	Truncated bool
	// Closed is set for a file of an application that was not opened, because not every account may read it.
	Closed bool
	// Repo is the git repository that tracks the file and has a copy elsewhere. RepoDiffers is set when it has another
	// version of the file.
	Repo        string
	RepoDiffers bool
	// EnvFile is set for a Compose file that hands the .env file beside it to a container.
	EnvFile bool
	// Group is the name of the group of the file, UsedBy the accounts besides its owner whose programs work with it, and
	// SharedGroup a group that all of these are in.
	Group, SharedGroup string
	UsedBy             []string
	// NoUserFound is set when no program, container or website was found that uses the file.
	NoUserFound bool
	Parents     []DirInfo
	Entries     []Entry
}

// PathIsFixed reports whether no other account than root can put something else in the place of the file.
func (f FileRecord) PathIsFixed() bool {
	if len(f.Parents) == 0 {
		return false
	}
	if above := path.Dir(f.Parents[0].Path); above != "/" && above != "." {
		return false // nothing is known about who can change it
	}
	return !slices.ContainsFunc(f.Parents, func(d DirInfo) bool { return d.UID != 0 || ParseMode(d.Mode)&0o022 != 0 })
}

// Fingerprint returns the truncated SHA-256 fingerprint used for credential values.
func Fingerprint(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])[:FingerprintHexLen]
}

// NormalizeMode converts stat output (GNU %a or BSD %Lp) into 4-digit octal permission bits.
func NormalizeMode(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	v, err := strconv.ParseUint(raw, 8, 32)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%04o", v&0o777)
}

// ParseMode returns permission bits from a 4-digit octal string.
func ParseMode(mode string) uint32 {
	v, err := strconv.ParseUint(strings.TrimSpace(mode), 8, 32)
	if err != nil {
		return 0
	}
	return uint32(v) & 0o777
}

// WorldAccessible reports whether any local user can read the file: o+r on the file and
// o+x on every recorded parent directory.
func (r FileRecord) WorldAccessible() bool {
	if ParseMode(r.Mode)&0o004 == 0 {
		return false
	}
	for _, d := range r.Parents {
		if ParseMode(d.Mode)&0o001 == 0 {
			return false
		}
	}
	return true
}

// SecretKindFor maps a credential entry to a secret kind used across Module 2.
func SecretKindFor(class, keyName, valueKind string) string {
	switch valueKind {
	case ValuePEM:
		return kindPEMPrivateKey
	case ValueURIUserinfo:
		return kindDatabaseConnectionURI
	case ValueAWSKeyID:
		return kindAWSAccessKey
	case ValueGitHub:
		return kindGitHubToken
	case ValueSlack:
		return kindSlackToken
	}
	leaf := keyName
	if i := strings.LastIndex(leaf, "."); i >= 0 {
		leaf = leaf[i+1:]
	}
	norm := normalizeName(leaf)
	if class == ClassLLMGateway && norm == "masterkey" {
		return KindLLMGatewayMasterKey
	}
	if IsKnownLLMKeyName(leaf) {
		return kindAIAPIKey
	}
	if class == ClassDotenv || class == ClassComposeFile {
		return appSecretKind(norm, valueKind)
	}
	switch class {
	case ClassAWSCLI:
		return kindAWSSecretKey
	case ClassGcloudADC, ClassAzureCLI, ClassOCICLI:
		return KindCloudCredential
	case ClassOCIAPIKey, ClassSSHPrivateKey:
		return kindPEMPrivateKey
	case ClassKubeconfig:
		return KindKubernetesCredential
	case ClassGitCredentials:
		return KindGitCredential
	case ClassClaudeCode, ClassCodexCLI:
		return KindAIOAuthToken
	}
	if valueKind == ValueSK || norm == "primaryapikey" || (class == ClassLLMGateway && norm == "apikey") {
		return kindAIAPIKey
	}
	return kindLongLivedAPIToken
}

// ValueKindOf returns the value kind of a secret kind that follows from the value itself, and ValueOther for the rest.
func ValueKindOf(secretKind string) string {
	switch secretKind {
	case kindDatabaseConnectionURI:
		return ValueURIUserinfo
	case kindAWSAccessKey:
		return ValueAWSKeyID
	case kindGitHubToken:
		return ValueGitHub
	case kindSlackToken:
		return ValueSlack
	case kindStripeAPIKey, kindAIAPIKey:
		return ValueSK
	case kindPEMPrivateKey:
		return ValuePEM
	}
	return ValueOther
}

// knownLLMKeyNames are environment/config names whose values are LLM provider or gateway
// keys. Many providers issue keys with a bare "sk-" prefix, so the name is the signal.
var knownLLMKeyNames = map[string]bool{
	"OPENAI_API_KEY": true, "ANTHROPIC_API_KEY": true, "ANTHROPIC_AUTH_TOKEN": true,
	"CLAUDE_CODE_OAUTH_TOKEN": true, "DEEPSEEK_API_KEY": true, "LITELLM_MASTER_KEY": true,
	"OPENROUTER_API_KEY": true, "GROQ_API_KEY": true, "MISTRAL_API_KEY": true,
	"GEMINI_API_KEY": true, "GOOGLE_API_KEY": true, "XAI_API_KEY": true, "TOGETHER_API_KEY": true,
	"TOGETHERAI_API_KEY": true, "COHERE_API_KEY": true, "CO_API_KEY": true,
	"PERPLEXITY_API_KEY": true, "PERPLEXITYAI_API_KEY": true, "FIREWORKS_API_KEY": true,
	"FIREWORKS_AI_API_KEY": true, "AZURE_OPENAI_API_KEY": true, "AZURE_API_KEY": true,
	"MOONSHOT_API_KEY": true, "DASHSCOPE_API_KEY": true, "ZHIPUAI_API_KEY": true,
	"VOYAGE_API_KEY": true, "CEREBRAS_API_KEY": true, "SAMBANOVA_API_KEY": true,
	"HUGGINGFACE_API_KEY": true, "HUGGINGFACEHUB_API_TOKEN": true, "HF_TOKEN": true,
	"REPLICATE_API_TOKEN": true, "ANYSCALE_API_KEY": true, "NVIDIA_API_KEY": true,
	"NVIDIA_NIM_API_KEY": true, "OLLAMA_API_KEY": true, "VERTEX_API_KEY": true,
}

// IsKnownLLMKeyName reports whether name (case-insensitive) is a known LLM provider or
// gateway key name, optionally with an application prefix (e.g. MYAPP_OPENAI_API_KEY).
func IsKnownLLMKeyName(name string) bool {
	upper := strings.ToUpper(strings.TrimSpace(name))
	if upper == "" {
		return false
	}
	if knownLLMKeyNames[upper] {
		return true
	}
	for known := range knownLLMKeyNames {
		if strings.HasSuffix(upper, "_"+known) {
			return true
		}
	}
	return false
}

// BuildFacts converts file records into secret.credential_file facts. Records with a
// repeated path are dropped (first wins). Facts carry metadata only.
func BuildFacts(collectorID, targetID, scanMode string, files []FileRecord, collectedAt time.Time) []core.Fact {
	if len(files) == 0 {
		return nil
	}
	if collectedAt.IsZero() {
		collectedAt = time.Now().UTC()
	}
	seen := make(map[string]bool, len(files))
	var unique []FileRecord
	for _, f := range files {
		if f.Path == "" || seen[f.Path] {
			continue
		}
		seen[f.Path] = true
		unique = append(unique, f)
	}
	sort.SliceStable(unique, func(i, j int) bool { return unique[i].Path < unique[j].Path })

	facts := make([]core.Fact, 0, len(unique))
	for _, f := range unique {
		data := fileData(f, collectedAt)
		data["home_user"], data["scan_mode"] = f.HomeUser, scanMode
		fact := core.NewFact(collectorID, targetID, FactKindCredentialFile, f.Path, data)
		fact.CollectedAt = collectedAt.UTC()
		facts = append(facts, fact)
	}
	return facts
}

// fileData is what the facts of all files have in common.
func fileData(f FileRecord, collectedAt time.Time) map[string]any {
	parents := make([]map[string]any, 0, len(f.Parents))
	for _, d := range f.Parents {
		parents = append(parents, map[string]any{
			"path": d.Path,
			"mode": d.Mode,
			"uid":  d.UID,
			"gid":  d.GID,
		})
	}
	entries := make([]map[string]any, 0, len(f.Entries))
	var inline, refs, encrypted int
	for _, e := range f.Entries {
		item := map[string]any{
			"key_name": e.KeyName,
			"line":     e.Line,
			"status":   e.Status,
		}
		switch e.Status {
		case StatusInline:
			inline++
		case StatusRef:
			refs++
		case StatusEncrypted:
			encrypted++
		}
		if e.ValueKind != "" {
			item["value_kind"] = e.ValueKind
			item["secret_kind"] = SecretKindFor(f.Class, e.KeyName, e.ValueKind)
		}
		if e.Fingerprint != "" {
			item["fingerprint"] = e.Fingerprint
		}
		entries = append(entries, item)
	}
	age := 0
	if f.MTimeUnix > 0 {
		mt := time.Unix(f.MTimeUnix, 0).UTC()
		if collectedAt.After(mt) {
			age = int(collectedAt.Sub(mt).Hours() / 24)
		}
	}
	perm := ParseMode(f.Mode)
	data := map[string]any{
		"path":               f.Path,
		"file_class":         f.Class,
		"mode":               f.Mode,
		"uid":                f.UID,
		"gid":                f.GID,
		"size_bytes":         f.Size,
		"mtime_unix":         f.MTimeUnix,
		"estimated_age_days": age,
		"world_readable":     perm&0o004 != 0,
		"group_readable":     perm&0o040 != 0,
		"world_accessible":   f.WorldAccessible(),
		"parent_dirs":        parents,
		"entries":            entries,
		"entry_count":        len(f.Entries),
		"inline_count":       inline,
		"ref_count":          refs,
		"encrypted_count":    encrypted,
		"truncated":          f.Truncated,
	}
	if f.PathIsFixed() {
		data["path_is_fixed"] = true
	}
	if f.Group != "" {
		data["group_name"] = f.Group
	}
	if len(f.UsedBy) > 0 {
		data["used_by"] = f.UsedBy
	}
	if f.SharedGroup != "" {
		data["shared_group_name"] = f.SharedGroup
	}
	return data
}

// ParseRecords parses the credential_files and the app_files section. The input comes from a remote host
// and is treated as untrusted: every field is validated and bounded.
//
// Line format (fields separated by "|"), the app_files section also has the last three:
//
//	scan|<mode>
//	dir|<path>|<mode>|<uid>|<gid>|<size>|<mtime>
//	file|<path>|<class>|<home user>|<mode>|<uid>|<gid>|<size>|<mtime>
//	trunc|<path>
//	entry|<path>|<line>|<status>|<value kind>|<key name>|<fingerprint>
//	end|<path>
//	closed|<path>
//	git|<path>|<repository>[|differs]
//	env_file|<path>
func ParseRecords(section string) ([]FileRecord, string) {
	var (
		files       []FileRecord
		scanMode    string
		pendingDirs []DirInfo
		cur         = -1
	)
	for _, raw := range strings.Split(section, "\n") {
		line := strings.TrimRight(raw, "\r")
		if line == "" {
			continue
		}
		parts := strings.Split(line, "|")
		switch parts[0] {
		case "scan":
			if len(parts) >= 2 {
				scanMode = cleanToken(parts[1])
			}
		case "dir":
			if len(parts) < 5 || !validPath(parts[1]) || len(pendingDirs) >= 32 {
				continue
			}
			pendingDirs = append(pendingDirs, DirInfo{
				Path: parts[1],
				Mode: NormalizeMode(parts[2]),
				UID:  atoiDefault(parts[3], -1),
				GID:  atoiDefault(parts[4], -1),
			})
		case "file":
			cur = -1
			if len(parts) < 9 || !validPath(parts[1]) || !knownClasses[parts[2]] || len(files) >= MaxFiles {
				pendingDirs = nil
				continue
			}
			rec := FileRecord{
				Path:      parts[1],
				Class:     parts[2],
				HomeUser:  cleanUser(parts[3]),
				Mode:      NormalizeMode(parts[4]),
				UID:       atoiDefault(parts[5], -1),
				GID:       atoiDefault(parts[6], -1),
				Size:      int64(atoiDefault(parts[7], 0)),
				MTimeUnix: int64(atoiDefault(parts[8], 0)),
			}
			for _, d := range pendingDirs {
				if d.Path == rec.Path || strings.HasPrefix(rec.Path, strings.TrimSuffix(d.Path, "/")+"/") {
					rec.Parents = append(rec.Parents, d)
				}
			}
			pendingDirs = nil
			files = append(files, rec)
			cur = len(files) - 1
		case "trunc":
			if cur >= 0 && len(parts) >= 2 && parts[1] == files[cur].Path {
				files[cur].Truncated = true
			}
		case "entry":
			if cur < 0 || len(parts) < 7 || parts[1] != files[cur].Path || len(files[cur].Entries) >= MaxEntriesPerFile {
				continue
			}
			e, ok := parseEntryFields(parts[2:])
			if ok {
				files[cur].Entries = append(files[cur].Entries, e)
			}
		case "closed":
			if cur >= 0 && len(parts) >= 2 && parts[1] == files[cur].Path {
				files[cur].Closed = true
			}
		case "git":
			if cur >= 0 && len(parts) >= 3 && parts[1] == files[cur].Path && strings.HasPrefix(parts[1], strings.TrimSuffix(parts[2], "/")+"/") {
				files[cur].Repo, files[cur].RepoDiffers = parts[2], len(parts) > 3 && parts[3] == "differs"
			}
		case "env_file":
			if cur >= 0 && len(parts) >= 2 && parts[1] == files[cur].Path {
				files[cur].EnvFile = true
			}
		case "end":
			cur = -1
		}
	}
	return files, scanMode
}

func parseEntryFields(f []string) (Entry, bool) {
	// f: line, status, value kind, key name, fingerprint (key names never contain "|").
	if len(f) < 5 {
		return Entry{}, false
	}
	lineNo := atoiDefault(f[0], 0)
	status := f[1]
	switch status {
	case StatusInline, StatusRef, StatusEncrypted:
	default:
		return Entry{}, false
	}
	key := truncate(sanitizeKeyPath(f[3]), MaxKeyNameLen)
	if key == "" {
		return Entry{}, false
	}
	e := Entry{KeyName: key, Line: lineNo, Status: status}
	if status != StatusRef {
		if !knownValueKinds[f[2]] {
			return Entry{}, false
		}
		e.ValueKind = f[2]
		e.Fingerprint = cleanFingerprint(f[4])
	}
	return e, true
}

// sanitizeKeyPath re-sanitizes a key path received from a host: sanitized components
// plus array indexes such as "[2]".
func sanitizeKeyPath(s string) string {
	return keyPathRe.ReplaceAllString(s, "_")
}

func cleanFingerprint(raw string) string {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "sha256:") {
		return ""
	}
	h := raw[len("sha256:"):]
	if len(h) != FingerprintHexLen {
		return ""
	}
	for _, c := range h {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return ""
		}
	}
	return raw
}

func validPath(p string) bool {
	if p == "" || p[0] != '/' || len(p) > maxPathLen {
		return false
	}
	return safeDisplay(p)
}

// safeDisplay accepts names in all languages. The script leaves out those with control characters or "|". A character
// that does not show, or that turns the order of the others around, could hide what a command is about.
func safeDisplay(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return r == '|' || !unicode.IsPrint(r) })
}

func cleanUser(u string) string {
	u = strings.TrimSpace(u)
	if u == "-" || !safeDisplay(u) || len(u) > 64 {
		return ""
	}
	return u
}

func cleanToken(s string) string {
	var b strings.Builder
	for _, c := range s {
		if c >= 'a' && c <= 'z' || c == '_' {
			b.WriteRune(c)
		}
		if b.Len() >= 16 {
			break
		}
	}
	return b.String()
}

func atoiDefault(s string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return def
	}
	return n
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
