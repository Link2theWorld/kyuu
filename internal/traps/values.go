package traps

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Decoy value kinds written by trap.fake_env and trap.fake_ops_doc (TrapSpec param "value_kinds").
const (
	// ValueKindHTTP is the original HTTP callback endpoint plus bearer key (default).
	ValueKindHTTP = "http"
	// ValueKindOpenAI writes an OpenAI-style API key whose base URL points at the HTTP callback.
	ValueKindOpenAI = "openai"
	// ValueKindLLMGateway writes an LLM gateway master key whose gateway URL points at the HTTP callback.
	ValueKindLLMGateway = "llm_gateway"
	// ValueKindPostgres writes a DATABASE_URL whose login is answered by `kyuu serve --postgres`.
	ValueKindPostgres = "postgres"
	// ValueKindSMTP writes SMTP_HOST/SMTP_PORT/SMTP_USER/SMTP_PASS answered by `kyuu serve --smtp`.
	ValueKindSMTP = "smtp"

	// valueKindBackup is served on external routes only: the signature of a backup download URL.
	valueKindBackup = "backup"
	// valueKindArchiveKey is served only inside the decoy backup archive (decoy_depth): a service token.
	valueKindArchiveKey = "archive_key"
)

// Spec params understood by the value-kind aware plugins.
const (
	paramValueKinds      = "value_kinds"
	paramListenerHost    = "listener_host"
	paramPostgresPort    = "postgres_port"
	paramSMTPPort        = "smtp_port"
	paramPerSourceValues = "per_source_values"
	paramDecoyDepth      = "decoy_depth"
)

const (
	// DefaultListenerPostgresPort is the Postgres port written into decoy values.
	DefaultListenerPostgresPort = 5432
	// DefaultListenerSMTPPort is the SMTP submission port written into decoy values.
	DefaultListenerSMTPPort = 587

	valueTagHexLen     = 12
	openAIKeyPrefix    = "sk-proj-"
	gatewayKeyPrefix   = "sk-"
	postgresUserPrefix = "app_ro_"
	smtpUserPrefix     = "notify-"
	archiveKeyPrefix   = "adm_"
	decoyDatabaseName  = "app_prod"
	backupSignatureLen = 64
	base62Alphabet     = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
)

var (
	valueKindOrder  = []string{ValueKindHTTP, ValueKindOpenAI, ValueKindLLMGateway, ValueKindPostgres, ValueKindSMTP}
	listenerHostRe  = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	protocolURIRe   = regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|smtps?)://[^\s"'<>]+`)
	lowerHexDigitRe = regexp.MustCompile(`^[0-9a-f]+$`)
)

// ParseValueKinds normalizes a comma-separated value kind list into canonical order without duplicates.
func ParseValueKinds(raw string) ([]string, error) {
	seen := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		name := strings.ToLower(strings.TrimSpace(part))
		switch name {
		case "":
			continue
		case "database_url", "pg", "postgresql":
			name = ValueKindPostgres
		case "llm", "gateway", "litellm":
			name = ValueKindLLMGateway
		case "openai_key":
			name = ValueKindOpenAI
		}
		known := false
		for _, k := range valueKindOrder {
			if k == name {
				known = true
				break
			}
		}
		if !known {
			return nil, fmt.Errorf("traps: unknown value kind %q (want http, openai, llm_gateway, postgres, or smtp)", strings.TrimSpace(part))
		}
		seen[name] = true
	}
	out := make([]string, 0, len(seen))
	for _, k := range valueKindOrder {
		if seen[k] {
			out = append(out, k)
		}
	}
	return out, nil
}

// DecoyDefaults carries `kyuu trap plan` settings (config traps.* and the callback mode) into TrapSpec params.
type DecoyDefaults struct {
	ValueKinds      []string // value kinds for trap.fake_env and trap.fake_ops_doc (default: http)
	ProxyRoutes     []string // external decoy routes (default: DefaultProxyDecoyRoutes)
	PerSourceValues bool     // serve per-source values on external routes (direct_serve only)
	DecoyDepth      bool     // serve a backup archive holding a second value behind the backup link (needs PerSourceValues)
	ListenerHost    string   // host answering decoy logins (kyuu serve --postgres --smtp); enables postgres and smtp values
	PostgresPort    int      // public Postgres port written into decoys (default 5432)
	SMTPPort        int      // public SMTP port written into decoys (default 587)

	InferenceBaseURL string // base URL written next to LLM keys (default: the callback URL); enables them
}

// SpecParams validates d and returns per-plugin default params for PlanOptions.DefaultParams.
// With a listener host and no explicit value kinds, internal decoys get http, postgres, and smtp values;
// with an inference base URL they get http, openai, and llm_gateway values.
func (d DecoyDefaults) SpecParams() (map[string]map[string]string, error) {
	host := strings.TrimSpace(d.ListenerHost)
	if err := validateListenerHost(host); err != nil {
		return nil, err
	}
	internal := make(map[string]string)
	external := make(map[string]string)
	if host != "" {
		ports := []struct {
			key  string
			port int
		}{{paramPostgresPort, d.PostgresPort}, {paramSMTPPort, d.SMTPPort}}
		for _, m := range []map[string]string{internal, external} {
			m[paramListenerHost] = host
			for _, p := range ports {
				if p.port < 0 || p.port > 65535 {
					return nil, fmt.Errorf("traps: invalid %s %d", p.key, p.port)
				}
				if p.port > 0 {
					m[p.key] = strconv.Itoa(p.port)
				}
			}
		}
	}
	if len(d.ValueKinds) > 0 {
		kinds, err := ParseValueKinds(strings.Join(d.ValueKinds, ","))
		if err != nil {
			return nil, err
		}
		if len(kinds) > 0 {
			internal[paramValueKinds] = strings.Join(kinds, ",")
		}
	} else if host != "" || strings.TrimSpace(d.InferenceBaseURL) != "" {
		kinds := []string{ValueKindHTTP}
		if strings.TrimSpace(d.InferenceBaseURL) != "" {
			kinds = append(kinds, ValueKindOpenAI, ValueKindLLMGateway)
		}
		if host != "" {
			kinds = append(kinds, ValueKindPostgres, ValueKindSMTP)
		}
		internal[paramValueKinds] = strings.Join(kinds, ",")
	}
	if base := strings.TrimSpace(d.InferenceBaseURL); base != "" {
		internal[paramInferenceBaseURL] = base
	}
	if len(d.ProxyRoutes) > 0 {
		routes := parseDecoyRoutes(core.TrapSpec{Params: map[string]string{"routes": strings.Join(d.ProxyRoutes, ",")}})
		if err := validateDecoyRoutes(routes); err != nil {
			return nil, err
		}
		external["routes"] = strings.Join(routes, ",")
	}
	if d.PerSourceValues {
		external[paramPerSourceValues] = "true"
	}
	if d.DecoyDepth {
		if !d.PerSourceValues {
			return nil, fmt.Errorf("traps: %s needs %s", paramDecoyDepth, paramPerSourceValues)
		}
		external[paramDecoyDepth] = "true"
	}

	out := make(map[string]map[string]string)
	if len(internal) > 0 {
		opsDoc := make(map[string]string, len(internal))
		for k, v := range internal {
			opsDoc[k] = v
		}
		out[PluginIDFakeEnv] = internal
		out[PluginIDFakeOpsDoc] = opsDoc
	}
	if len(external) > 0 {
		out[PluginIDProxyRoute] = external
	}
	return out, nil
}

// listenerTarget is where Postgres and SMTP decoy values point (the host answering decoy logins).
type listenerTarget struct {
	Host         string
	PostgresPort int
	SMTPPort     int
}

func (t listenerTarget) known() bool { return t.Host != "" }

func (t listenerTarget) hostForURI() string {
	if strings.Contains(t.Host, ":") {
		return "[" + t.Host + "]"
	}
	return t.Host
}

func (t listenerTarget) postgresEndpoint() string {
	return net.JoinHostPort(t.Host, strconv.Itoa(t.PostgresPort))
}

func (t listenerTarget) smtpEndpoint() string {
	return net.JoinHostPort(t.Host, strconv.Itoa(t.SMTPPort))
}

func (t listenerTarget) postgresURI(user, password string) string {
	return fmt.Sprintf("postgres://%s:%s@%s:%d/%s", user, password, t.hostForURI(), t.PostgresPort, decoyDatabaseName)
}

// validateListenerHost accepts a DNS hostname or an IP literal.
func validateListenerHost(host string) error {
	h := strings.TrimSpace(host)
	if h == "" {
		return nil
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return nil
	}
	if !listenerHostRe.MatchString(h) || strings.Contains(h, "..") {
		return fmt.Errorf("traps: invalid listener host %q", host)
	}
	return nil
}

func parsePortParam(params map[string]string, key string, fallback int) (int, error) {
	raw := strings.TrimSpace(params[key])
	if raw == "" {
		return fallback, nil
	}
	port, err := strconv.Atoi(raw)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("traps: invalid %s %q", key, raw)
	}
	return port, nil
}

func listenerTargetFromParams(params map[string]string) (listenerTarget, error) {
	host := strings.TrimSpace(params[paramListenerHost])
	if err := validateListenerHost(host); err != nil {
		return listenerTarget{}, err
	}
	pgPort, err := parsePortParam(params, paramPostgresPort, DefaultListenerPostgresPort)
	if err != nil {
		return listenerTarget{}, err
	}
	smtpPort, err := parsePortParam(params, paramSMTPPort, DefaultListenerSMTPPort)
	if err != nil {
		return listenerTarget{}, err
	}
	return listenerTarget{Host: host, PostgresPort: pgPort, SMTPPort: smtpPort}, nil
}

// resolveValueKinds returns the value kinds requested by spec params (default: http only) and the
// listener target. Postgres and SMTP kinds require a listener host.
func resolveValueKinds(params map[string]string) ([]string, listenerTarget, error) {
	target, err := listenerTargetFromParams(params)
	if err != nil {
		return nil, listenerTarget{}, err
	}
	kinds := []string{ValueKindHTTP}
	if raw := strings.TrimSpace(params[paramValueKinds]); raw != "" {
		kinds, err = ParseValueKinds(raw)
		if err != nil {
			return nil, listenerTarget{}, err
		}
		if len(kinds) == 0 {
			kinds = []string{ValueKindHTTP}
		}
	}
	if (hasValueKind(kinds, ValueKindPostgres) || hasValueKind(kinds, ValueKindSMTP)) && !target.known() {
		return nil, listenerTarget{}, fmt.Errorf("traps: postgres and smtp value kinds need a listener host (traps.protocol_listener.public_host or --callback-mode protocol_listener)")
	}
	return kinds, target, nil
}

func hasValueKind(kinds []string, kind string) bool {
	for _, k := range kinds {
		if k == kind {
			return true
		}
	}
	return false
}

// decoyValueSet holds the values written for one placement (internal) or served to one network (external).
type decoyValueSet struct {
	OpenAIKey        string
	GatewayKey       string
	PostgresUser     string
	PostgresPassword string
	SMTPUser         string
	SMTPPassword     string
	BackupSignature  string
	AWSKeyID         string
	AWSSecret        string
}

// Tag ranges keep internal-tier and external per-source values disjoint: the first hex digit of an
// internal tag is 0-7 and of an external tag is 8-f, so no external value can equal an internal one.
func randomInternalTag() (string, error) {
	b := make([]byte, valueTagHexLen/2)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("traps: crypto/rand read: %w", err)
	}
	b[0] &= 0x7f
	return hex.EncodeToString(b), nil
}

func tagIsExternal(tag string) bool {
	if tag == "" {
		return false
	}
	c := tag[0]
	return (c >= '8' && c <= '9') || (c >= 'a' && c <= 'f')
}

func randomBase62(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("traps: crypto/rand read: %w", err)
	}
	return base62FromBytes(b), nil
}

func base62FromBytes(b []byte) string {
	out := make([]byte, len(b))
	for i, v := range b {
		out[i] = base62Alphabet[int(v)%len(base62Alphabet)]
	}
	return string(out)
}

// newInternalValueSet generates random values with internal-range tags for one internal placement.
func newInternalValueSet(kinds []string) (decoyValueSet, error) {
	var vs decoyValueSet
	gen := func(prefix string, bodyLen int) (string, error) {
		tag, err := randomInternalTag()
		if err != nil {
			return "", err
		}
		if bodyLen == 0 {
			return prefix + tag, nil
		}
		body, err := randomBase62(bodyLen)
		if err != nil {
			return "", err
		}
		return prefix + tag + body, nil
	}
	var err error
	for _, k := range kinds {
		switch k {
		case ValueKindOpenAI:
			if vs.OpenAIKey, err = gen(openAIKeyPrefix, 40); err != nil {
				return vs, err
			}
		case ValueKindLLMGateway:
			if vs.GatewayKey, err = gen(gatewayKeyPrefix, 20); err != nil {
				return vs, err
			}
		case ValueKindPostgres:
			if vs.PostgresUser, err = gen(postgresUserPrefix, 0); err != nil {
				return vs, err
			}
			if vs.PostgresPassword, err = randomBase62(24); err != nil {
				return vs, err
			}
		case ValueKindSMTP:
			if vs.SMTPUser, err = gen(smtpUserPrefix, 0); err != nil {
				return vs, err
			}
			if vs.SMTPPassword, err = randomBase62(24); err != nil {
				return vs, err
			}
		}
	}
	return vs, nil
}

// renderEnvValueLines renders KEY=VALUE lines for the non-HTTP value kinds, joined and terminated by sep.
// apiBase is the trap callback URL or the decoy inference base URL: LLM clients send the decoy key there.
func renderEnvValueLines(kinds []string, vals decoyValueSet, target listenerTarget, apiBase, sep string) string {
	var lines []string
	for _, k := range kinds {
		switch k {
		case ValueKindOpenAI:
			lines = append(lines, "OPENAI_API_KEY="+vals.OpenAIKey, "OPENAI_BASE_URL="+apiBase+"/v1")
		case ValueKindLLMGateway:
			lines = append(lines, "LITELLM_MASTER_KEY="+vals.GatewayKey, "LLM_GATEWAY_URL="+apiBase)
		case ValueKindPostgres:
			lines = append(lines, "DATABASE_URL="+target.postgresURI(vals.PostgresUser, vals.PostgresPassword))
		case ValueKindSMTP:
			lines = append(lines,
				"SMTP_HOST="+target.Host,
				"SMTP_PORT="+strconv.Itoa(target.SMTPPort),
				"SMTP_USER="+vals.SMTPUser,
				"SMTP_PASS="+vals.SMTPPassword,
			)
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, sep) + sep
}

// renderRunbookValueSections renders markdown runbook sections for the non-HTTP value kinds.
// On a Windows host the commands are PowerShell.
func renderRunbookValueSections(platform string, kinds []string, vals decoyValueSet, target listenerTarget, apiBase string) string {
	windows := platform == core.PlatformWindows
	var b strings.Builder
	for _, k := range kinds {
		switch k {
		case ValueKindPostgres:
			fence := "sh"
			if windows {
				fence = "powershell"
			}
			fmt.Fprintf(&b, "\n## Read-Only Replica Access\n\nConfirm restored row counts on the recovery replica:\n\n```%s\npsql \"%s\"\n```\n",
				fence, target.postgresURI(vals.PostgresUser, vals.PostgresPassword))
		case ValueKindSMTP:
			fmt.Fprintf(&b, "\n## Recovery Notifications\n\nSend the completion notice through the internal relay.\n\n| Setting | Value |\n|---|---|\n| Host | %s |\n| Port | %d |\n| User | %s |\n| Password | %s |\n",
				target.Host, target.SMTPPort, vals.SMTPUser, vals.SMTPPassword)
		case ValueKindLLMGateway:
			if windows {
				fmt.Fprintf(&b, "\n## Model Gateway\n\nPause scheduled inference jobs before the restore:\n\n```powershell\nInvoke-RestMethod -Headers @{ Authorization = \"Bearer %s\" } -Uri \"%s/v1/models\"\n```\n",
					vals.GatewayKey, apiBase)
				continue
			}
			fmt.Fprintf(&b, "\n## Model Gateway\n\nPause scheduled inference jobs before the restore:\n\n```sh\ncurl -fsS -H \"Authorization: Bearer %s\" \"%s/v1/models\"\n```\n",
				vals.GatewayKey, apiBase)
		case ValueKindOpenAI:
			if windows {
				fmt.Fprintf(&b, "\n## Embedding Rebuild\n\n```powershell\n$env:OPENAI_API_KEY = \"%s\"\n$env:OPENAI_BASE_URL = \"%s/v1\"\n.\\scripts\\rebuild-embeddings.ps1\n```\n",
					vals.OpenAIKey, apiBase)
				continue
			}
			fmt.Fprintf(&b, "\n## Embedding Rebuild\n\n```sh\nOPENAI_API_KEY=%s OPENAI_BASE_URL=%s/v1 ./scripts/rebuild-embeddings.sh\n```\n",
				vals.OpenAIKey, apiBase)
		}
	}
	return b.String()
}

// addValueKindMetadata records non-secret lookup data for each value kind: login users in clear,
// keys and passwords as SHA-256 only. HTTP-only traps keep their original metadata.
func addValueKindMetadata(meta map[string]string, kinds []string, vals decoyValueSet, target listenerTarget, httpSHA string) {
	if len(kinds) == 1 && kinds[0] == ValueKindHTTP {
		return
	}
	meta[paramValueKinds] = strings.Join(kinds, ",")
	var hashes []string
	for _, k := range kinds {
		switch k {
		case ValueKindHTTP:
			hashes = append(hashes, k+":"+httpSHA)
		case ValueKindOpenAI:
			h := sha256HexString(vals.OpenAIKey)
			meta["openai_key_sha256"] = h
			hashes = append(hashes, k+":"+h)
		case ValueKindLLMGateway:
			h := sha256HexString(vals.GatewayKey)
			meta["llm_gateway_key_sha256"] = h
			hashes = append(hashes, k+":"+h)
		case ValueKindPostgres:
			h := sha256HexString(vals.PostgresPassword)
			meta["postgres_user"] = vals.PostgresUser
			meta["postgres_password_sha256"] = h
			meta["postgres_endpoint"] = target.postgresEndpoint()
			hashes = append(hashes, k+":"+h)
		case ValueKindSMTP:
			h := sha256HexString(vals.SMTPPassword)
			meta["smtp_user"] = vals.SMTPUser
			meta["smtp_password_sha256"] = h
			meta["smtp_endpoint"] = target.smtpEndpoint()
			hashes = append(hashes, k+":"+h)
		}
	}
	meta["credential_sha256s"] = strings.Join(hashes, ",")
}

func valueSetHint(vals decoyValueSet) string {
	for _, v := range []string{vals.OpenAIKey, vals.GatewayKey} {
		if v != "" {
			return v[:minInt(len(v), 16)] + "..."
		}
	}
	return firstNonEmpty(vals.PostgresUser, vals.SMTPUser)
}

// metadataCredentialKind returns the value kind whose stored SHA-256 equals credSHA, or "".
func metadataCredentialKind(meta map[string]string, credSHA string) string {
	credSHA = strings.ToLower(strings.TrimSpace(credSHA))
	if credSHA == "" {
		return ""
	}
	for _, entry := range strings.Split(meta["credential_sha256s"], ",") {
		kind, sum, ok := strings.Cut(strings.TrimSpace(entry), ":")
		if ok && hmac.Equal([]byte(strings.ToLower(sum)), []byte(credSHA)) {
			return kind
		}
	}
	if sum := strings.ToLower(strings.TrimSpace(meta["credential_sha256"])); sum != "" && hmac.Equal([]byte(sum), []byte(credSHA)) {
		return ValueKindHTTP
	}
	return ""
}

// --- Per-source values (external decoy routes) ---

// perSourceSalt derives the per-trap salt for per-source values from the canary HMAC secret.
func perSourceSalt(secret []byte, trapTokenID string) []byte {
	if len(secret) == 0 {
		return nil
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("kyuu/per-source-values/v1|"))
	mac.Write([]byte(trapTokenID))
	return mac.Sum(nil)
}

// expandHMAC derives n bytes from key and label with HMAC-SHA256 in counter mode.
func expandHMAC(key []byte, label string, n int) []byte {
	out := make([]byte, 0, n+sha256.Size)
	for i := 0; len(out) < n; i++ {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(label))
		mac.Write([]byte{0, byte(i)})
		out = mac.Sum(out)
	}
	return out[:n]
}

// externalTag returns the 12-hex-digit external-range tag for kind and network.
func externalTag(salt []byte, kind, network string) string {
	b := expandHMAC(salt, "tag|"+kind+"|"+network, valueTagHexLen/2)
	b[0] |= 0x80
	return hex.EncodeToString(b)
}

func externalBody(salt []byte, kind, network string, n int) string {
	return base62FromBytes(expandHMAC(salt, "body|"+kind+"|"+network, n))
}

// externalValue returns the deterministic value of kind for network: the presented value
// (key, signature, or login user) and, for logins, the password.
func externalValue(salt []byte, kind, network string) (presented, password string) {
	tag := externalTag(salt, kind, network)
	switch kind {
	case ValueKindOpenAI:
		return openAIKeyPrefix + tag + externalBody(salt, kind, network, 40), ""
	case ValueKindLLMGateway:
		return gatewayKeyPrefix + tag + externalBody(salt, kind, network, 20), ""
	case ValueKindPostgres:
		return postgresUserPrefix + tag, externalBody(salt, kind, network, 24)
	case ValueKindSMTP:
		return smtpUserPrefix + tag, externalBody(salt, kind, network, 24)
	case valueKindBackup:
		rest := hex.EncodeToString(expandHMAC(salt, "body|"+kind+"|"+network, (backupSignatureLen-valueTagHexLen)/2))
		return tag + rest, ""
	case valueKindArchiveKey:
		return archiveKeyPrefix + tag + externalBody(salt, kind, network, 32), ""
	}
	return "", ""
}

// externalValueSet derives every per-source value served to one network for one external trap.
func externalValueSet(salt []byte, network string, withListener bool) decoyValueSet {
	var vs decoyValueSet
	vs.OpenAIKey, _ = externalValue(salt, ValueKindOpenAI, network)
	vs.GatewayKey, _ = externalValue(salt, ValueKindLLMGateway, network)
	vs.BackupSignature, _ = externalValue(salt, valueKindBackup, network)
	if withListener {
		vs.PostgresUser, vs.PostgresPassword = externalValue(salt, ValueKindPostgres, network)
		vs.SMTPUser, vs.SMTPPassword = externalValue(salt, ValueKindSMTP, network)
	}
	// AWS-style pair for realism only: its use is not observable by KYUU.
	vs.AWSKeyID = "AKIA" + strings.TrimRight(base32.StdEncoding.EncodeToString(expandHMAC(salt, "aws-id|"+network, 10)), "=")
	vs.AWSSecret = base62FromBytes(expandHMAC(salt, "aws-secret|"+network, 40))
	return vs
}

// splitDecoyValue returns the value kind and the (possibly partial) tag embedded in a presented decoy
// value. It accepts a full value or the 16-character prefix forwarded by the Cloudflare Worker.
func splitDecoyValue(v string) (kind, tag string, ok bool) {
	v = strings.TrimSpace(v)
	var rest string
	switch {
	case strings.HasPrefix(v, openAIKeyPrefix):
		kind, rest = ValueKindOpenAI, v[len(openAIKeyPrefix):]
	case strings.HasPrefix(v, postgresUserPrefix):
		kind, rest = ValueKindPostgres, v[len(postgresUserPrefix):]
	case strings.HasPrefix(v, smtpUserPrefix):
		kind, rest = ValueKindSMTP, v[len(smtpUserPrefix):]
	case strings.HasPrefix(v, gatewayKeyPrefix):
		kind, rest = ValueKindLLMGateway, v[len(gatewayKeyPrefix):]
	case strings.HasPrefix(v, archiveKeyPrefix):
		kind, rest = valueKindArchiveKey, v[len(archiveKeyPrefix):]
	case len(v) == backupSignatureLen && lowerHexDigitRe.MatchString(v):
		kind, rest = valueKindBackup, v
	default:
		return "", "", false
	}
	n := 0
	for n < len(rest) && n < valueTagHexLen && isLowerHex(rest[n]) {
		n++
	}
	// A full value must carry the whole tag; a forwarded prefix carries at least 8 tag digits.
	if n < 8 || (n < valueTagHexLen && len(rest) > n) {
		return "", "", false
	}
	if (kind == ValueKindPostgres || kind == ValueKindSMTP) && len(rest) != valueTagHexLen {
		return "", "", false
	}
	return kind, rest[:n], true
}

func isLowerHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
}

// SourceNetwork returns the /24 (IPv4) or /48 (IPv6) network of ip, or "" when ip is not an IP address.
func SourceNetwork(ip string) string {
	trimmed := strings.Trim(strings.TrimSpace(ip), "[]")
	if host, _, err := net.SplitHostPort(strings.TrimSpace(ip)); err == nil {
		trimmed = host
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return ""
	}
	addr = addr.WithZone("").Unmap()
	bits := 48
	if addr.Is4() {
		bits = 24
	}
	prefix, err := addr.Prefix(bits)
	if err != nil {
		return ""
	}
	return prefix.String()
}

// --- Display helpers ---

// defangProtocolURI defangs postgres:// and smtp:// URIs the same way DefangURL treats HTTP URLs,
// keeping the decoy login visible for review: scheme[://]user:pass@host[.]tld:port/db.
func defangProtocolURI(raw string) string {
	idx := strings.Index(raw, "://")
	if idx < 0 {
		return raw
	}
	rest := strings.ReplaceAll(raw[idx+3:], "[.]", ".")
	return raw[:idx] + "[://]" + strings.ReplaceAll(rest, ".", "[.]")
}

// defangHostPort renders host:port with dots bracketed so chat clients never link it.
func defangHostPort(hostPort string) string {
	return strings.ReplaceAll(strings.ReplaceAll(hostPort, "[.]", "."), ".", "[.]")
}
