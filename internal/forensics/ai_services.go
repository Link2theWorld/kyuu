package forensics

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// AI service identifiers used in AIServiceArtifact.Service.
const (
	AIServiceChatUI     = "chat_ui"
	AIServiceLLMGateway = "llm_gateway"
)

// AIServiceArtifact kinds.
const (
	AIArtifactSource     = "source"      // database, config, credential config, or export file with its collection status
	AIArtifactProcess    = "process"     // running chat UI or gateway process or container
	AIArtifactEnv        = "env"         // allowlisted environment variable with a reduced value
	AIArtifactCode       = "code"        // chat UI tool or function row
	AIArtifactSetting    = "setting"     // gateway setting such as store_model_in_db
	AIArtifactModelRoute = "model_route" // gateway model with an explicit api_base
	AIArtifactCallback   = "callback"    // external_account credential config or callback endpoint
	AIArtifactMCPServer  = "mcp_server"  // gateway MCP server definition
	AIArtifactCustomCode = "custom_code" // custom guardrail or callback code
	AIArtifactVirtualKey = "virtual_key" // gateway virtual key (operator export only)
)

// AIServiceArtifact origins.
const (
	AIOriginWebUIDB          = "webui_db"
	AIOriginSQLiteRows       = "sqlite3_rows"
	AIOriginConfig           = "config"
	AIOriginCredentialConfig = "credential_config"
	AIOriginProcessEnv       = "process_env"
	AIOriginContainerEnv     = "container_env"
	AIOriginProcfs           = "procfs"
	AIOriginDocker           = "docker"
	AIOriginExport           = "export"
)

// Creator status values for AIServiceArtifact.CreatorStatus.
const (
	AICreatorListed     = "listed"     // creator present in the collected user table
	AICreatorUnlisted   = "unlisted"   // user table collected, creator absent
	AICreatorUnverified = "unverified" // no user table available
)

const (
	aiMaxCodeBytes        = 1 << 20
	aiMaxSpecsBytes       = 256 << 10
	aiMaxArtifacts        = 5000
	aiMaxExcerpts         = 4
	aiExcerptRunes        = 160
	aiMaxHosts            = 8
	aiMaxFingerprints     = 16
	aiMaxConfigBytes      = 1 << 20
	aiMaxDecodedDBBytes   = 64 << 20
	aiMaxEncodedBlobBytes = 24 << 20
	aiMaxRowsPerTable     = 500
	aiMaxRawRows          = 4 * 5000
)

// AIServiceArtifact is one read-only observation about a self-hosted chat UI or LLM gateway.
// It carries identifiers, timestamps, masked creators, SHA-256 hashes, indicator names, and
// bounded, escaped excerpts. It never carries secret values or complete code bodies.
type AIServiceArtifact struct {
	Service              string     `json:"service"`
	Kind                 string     `json:"kind"`
	Origin               string     `json:"origin"`
	Location             string     `json:"location,omitempty"`
	ItemID               string     `json:"item_id,omitempty"`
	Name                 string     `json:"name,omitempty"`
	ItemType             string     `json:"item_type,omitempty"`
	Status               string     `json:"status,omitempty"`
	Detail               string     `json:"detail,omitempty"`
	CreatedAt            *time.Time `json:"created_at,omitempty"`
	UpdatedAt            *time.Time `json:"updated_at,omitempty"`
	CreatorID            string     `json:"creator_id,omitempty"`
	CreatorEmail         string     `json:"creator_email,omitempty"`
	CreatorRole          string     `json:"creator_role,omitempty"`
	CreatorStatus        string     `json:"creator_status,omitempty"`
	Active               bool       `json:"active"`
	ContentSHA256        string     `json:"content_sha256,omitempty"`
	ContentBytes         int        `json:"content_bytes,omitempty"`
	ContentTruncated     bool       `json:"content_truncated,omitempty"`
	Indicators           []string   `json:"indicators,omitempty"`
	Excerpts             []string   `json:"excerpts,omitempty"`
	Hosts                []string   `json:"hosts,omitempty"`
	Endpoint             string     `json:"endpoint,omitempty"`
	EndpointHost         string     `json:"endpoint_host,omitempty"`
	Command              string     `json:"command,omitempty"`
	CredentialSourceFile string     `json:"credential_source_file,omitempty"`
	Value                string     `json:"value,omitempty"`
	Fingerprints         []string   `json:"fingerprints,omitempty"`
	Count                int        `json:"count,omitempty"`
}

func (a AIServiceArtifact) hasIndicator(name string) bool {
	for _, ind := range a.Indicators {
		if ind == name {
			return true
		}
	}
	return false
}

func (a AIServiceArtifact) sanitized() AIServiceArtifact {
	cp := a
	cp.Location = SanitizeRawForensicText(a.Location)
	cp.ItemID = SanitizeRawForensicText(a.ItemID)
	cp.Name = SanitizeRawForensicText(a.Name)
	cp.Detail = SanitizeRawForensicText(a.Detail)
	cp.Endpoint = SanitizeRawForensicText(a.Endpoint)
	cp.Command = SanitizeRawForensicText(a.Command)
	cp.Value = SanitizeRawForensicText(a.Value)
	cp.CredentialSourceFile = SanitizeRawForensicText(a.CredentialSourceFile)
	cp.Indicators = append([]string(nil), a.Indicators...)
	cp.Hosts = append([]string(nil), a.Hosts...)
	cp.Fingerprints = append([]string(nil), a.Fingerprints...)
	if len(a.Excerpts) > 0 {
		cp.Excerpts = make([]string, len(a.Excerpts))
		for i, ex := range a.Excerpts {
			cp.Excerpts[i] = SanitizeRawForensicText(ex)
		}
	}
	if a.CreatedAt != nil {
		ts := a.CreatedAt.UTC()
		cp.CreatedAt = &ts
	}
	if a.UpdatedAt != nil {
		ts := a.UpdatedAt.UTC()
		cp.UpdatedAt = &ts
	}
	return cp
}

// cutRawForensicSection removes the last `===KYUU_FORENSIC:<name>===` section from a raw collector
// stream. The collector emits ai_services last, so a marker planted in earlier file content cannot
// displace it. It returns the section body, the stream without the section, and whether it was found.
func cutRawForensicSection(raw, name string) (string, string, bool) {
	marker := "===KYUU_FORENSIC:" + name + "==="
	start, bodyStart := -1, -1
	for pos := 0; pos < len(raw); {
		idx := strings.Index(raw[pos:], marker)
		if idx < 0 {
			break
		}
		idx += pos
		lineStart := strings.LastIndexByte(raw[:idx], '\n') + 1
		lineEnd := len(raw)
		if nl := strings.IndexByte(raw[idx:], '\n'); nl >= 0 {
			lineEnd = idx + nl
		}
		if strings.TrimSpace(raw[lineStart:idx]) == "" && strings.TrimSpace(raw[idx+len(marker):lineEnd]) == "" {
			start = lineStart
			bodyStart = lineEnd
			if bodyStart < len(raw) {
				bodyStart++
			}
		}
		pos = idx + len(marker)
	}
	if start < 0 {
		return "", raw, false
	}
	end := len(raw)
	for pos := bodyStart; pos < len(raw); {
		idx := strings.Index(raw[pos:], "===KYUU_FORENSIC:")
		if idx < 0 {
			break
		}
		idx += pos
		lineStart := strings.LastIndexByte(raw[:idx], '\n') + 1
		if lineStart >= bodyStart && strings.TrimSpace(raw[lineStart:idx]) == "" {
			end = lineStart
			break
		}
		pos = idx + 1
	}
	return raw[bodyStart:end], raw[:start] + raw[end:], true
}

type aiRawDB struct {
	id       string
	service  string
	path     string
	sha256   string
	status   string
	encoding string
	size     int64
	walSize  int64
	blobs    map[string]*strings.Builder
	complete map[string]bool
	overflow bool
	rows     [][]string
	notes    []string
}

type aiRawConfig struct {
	id      string
	path    string
	sha256  string
	status  string
	size    int64
	lines   []string
	bytes   int
	overCap bool
}

type aiSectionParser struct {
	policy     AIServicePolicy
	scan       map[string]string
	ended      bool
	curService string
	dbs        []*aiRawDB
	dbByID     map[string]*aiRawDB
	cfgs       []*aiRawConfig
	cfgByID    map[string]*aiRawConfig
	mounts     []string
	artifacts  []AIServiceArtifact
	blob       *strings.Builder
	blobDB     *aiRawDB
	blobPart   string
}

// parseAIServicesSection parses the raw ai_services section emitted by the collector script.
// Shipped chat UI databases are decoded into a private temporary directory, opened read-only,
// and deleted again; only non-secret fields survive. The returned summary is safe for the
// evidence bag.
func parseAIServicesSection(block string, policy AIServicePolicy) ([]AIServiceArtifact, string) {
	p := &aiSectionParser{
		policy:  policy,
		dbByID:  make(map[string]*aiRawDB),
		cfgByID: make(map[string]*aiRawConfig),
	}
	p.parse(block)
	return p.finish()
}

func (p *aiSectionParser) add(a AIServiceArtifact) {
	if len(p.artifacts) >= aiMaxArtifacts {
		return
	}
	p.artifacts = append(p.artifacts, a)
}

func (p *aiSectionParser) parse(block string) {
	for _, rawLine := range strings.Split(block, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if p.blob != nil {
			if strings.HasPrefix(line, "AI_BLOB_END") {
				p.blobDB.complete[p.blobPart] = true
				p.blob = nil
				continue
			}
			if !strings.HasPrefix(line, "AI_") {
				chunk := strings.TrimSpace(line)
				if p.blob.Len()+len(chunk) > aiMaxEncodedBlobBytes {
					p.blobDB.overflow = true
					continue
				}
				p.blob.WriteString(chunk)
				continue
			}
			// A record line inside a blob means the blob was cut short.
			p.blob = nil
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		switch fields[0] {
		case "AI_SCAN":
			p.scan = parseTabKV(fields[1:])
		case "AI_PROC":
			kv := parseTabKV(fields[1:])
			p.curService = aiServiceName(kv["service"])
			p.add(AIServiceArtifact{
				Service:  p.curService,
				Kind:     AIArtifactProcess,
				Origin:   AIOriginProcfs,
				ItemID:   aiClean(kv["pid"], 16),
				ItemType: "process",
				Active:   true,
			})
		case "AI_CONTAINER":
			kv := parseTabKV(fields[1:])
			p.curService = aiServiceName(kv["service"])
			p.add(AIServiceArtifact{
				Service:  p.curService,
				Kind:     AIArtifactProcess,
				Origin:   AIOriginDocker,
				ItemID:   aiClean(kv["id"], 64),
				ItemType: "container",
			})
		case "AI_ENV":
			kv := parseTabKV(fields[1:])
			name := aiClean(kv["name"], 64)
			if name == "" {
				continue
			}
			origin := AIOriginProcessEnv
			if strings.HasPrefix(kv["source"], "container:") {
				origin = AIOriginContainerEnv
			}
			p.add(AIServiceArtifact{
				Service:  defaultStr(p.curService, AIServiceLLMGateway),
				Kind:     AIArtifactEnv,
				Origin:   origin,
				Location: aiClean(kv["source"], 96),
				ItemID:   name,
				Name:     name,
				Value:    aiClean(kv["value"], 256),
			})
		case "AI_MOUNT":
			kv := parseTabKV(fields[1:])
			p.mounts = append(p.mounts, fmt.Sprintf("container=%s source=%s dest=%s",
				aiSummaryValue(aiClean(kv["container"], 64)),
				aiSummaryValue(aiClean(kv["source"], 256)),
				aiSummaryValue(aiClean(kv["dest"], 256))))
		case "AI_DB":
			kv := parseTabKV(fields[1:])
			id := strings.TrimSpace(kv["id"])
			if id == "" || p.dbByID[id] != nil {
				continue
			}
			db := &aiRawDB{
				id:       id,
				service:  aiServiceName(kv["service"]),
				path:     aiClean(kv["path"], 512),
				sha256:   strings.ToLower(strings.TrimSpace(kv["sha256"])),
				status:   aiClean(kv["status"], 32),
				encoding: strings.TrimSpace(kv["encoding"]),
				size:     aiParseInt64(kv["size"]),
				walSize:  aiParseInt64(kv["wal_size"]),
				blobs:    make(map[string]*strings.Builder),
				complete: make(map[string]bool),
			}
			p.dbs = append(p.dbs, db)
			p.dbByID[id] = db
		case "AI_BLOB_BEGIN":
			kv := parseTabKV(fields[1:])
			db := p.dbByID[kv["id"]]
			part := kv["part"]
			if db == nil || (part != "main" && part != "wal") || db.blobs[part] != nil {
				continue
			}
			b := &strings.Builder{}
			db.blobs[part] = b
			p.blob, p.blobDB, p.blobPart = b, db, part
		case "AI_ROW":
			if len(fields) < 3 {
				continue
			}
			db := p.dbByID[fields[1]]
			if db == nil || len(db.rows) >= aiMaxRawRows {
				continue
			}
			db.rows = append(db.rows, append([]string(nil), fields[2:]...))
		case "AI_NOTE":
			kv := parseTabKV(fields[1:])
			if db := p.dbByID[kv["id"]]; db != nil {
				db.notes = appendUniqueStr(db.notes, aiClean(kv["note"], 64))
			}
		case "AI_CONFIG":
			kv := parseTabKV(fields[1:])
			id := strings.TrimSpace(kv["id"])
			if id == "" || p.cfgByID[id] != nil {
				continue
			}
			cfg := &aiRawConfig{
				id:     id,
				path:   aiClean(kv["path"], 512),
				sha256: strings.ToLower(strings.TrimSpace(kv["sha256"])),
				status: aiClean(kv["status"], 32),
				size:   aiParseInt64(kv["size"]),
			}
			p.cfgs = append(p.cfgs, cfg)
			p.cfgByID[id] = cfg
		case "AI_CFG":
			parts := strings.SplitN(line, "\t", 3)
			if len(parts) < 2 {
				continue
			}
			cfg := p.cfgByID[parts[1]]
			if cfg == nil {
				continue
			}
			text := ""
			if len(parts) == 3 {
				text = parts[2]
			}
			if cfg.bytes+len(text)+1 > aiMaxConfigBytes {
				cfg.overCap = true
				continue
			}
			cfg.bytes += len(text) + 1
			cfg.lines = append(cfg.lines, text)
		case "AI_CREDCFG":
			p.addCredentialConfig(parseTabKV(fields[1:]))
		case "AI_END":
			p.ended = true
		}
	}
}

func (p *aiSectionParser) addCredentialConfig(kv map[string]string) {
	location := aiClean(kv["path"], 512)
	kind := aiClean(kv["kind"], 32)
	p.add(AIServiceArtifact{
		Service:  AIServiceLLMGateway,
		Kind:     AIArtifactSource,
		Origin:   AIOriginCredentialConfig,
		Location: location,
		ItemType: "credential_config",
		Status:   "analyzed",
		Value:    kind,
		Detail:   "pem_present=" + aiClean(kv["pem_present"], 8),
	})
	if kind != "external_account" {
		return
	}
	cfg := map[string]any{
		"type":                              "external_account",
		"token_url":                         kv["exchange_url"],
		"service_account_impersonation_url": kv["impersonation_url"],
		"credential_source": map[string]any{
			"file": kv["source_file"],
			"url":  kv["source_url"],
		},
	}
	p.add(externalAccountArtifact(cfg, "credential_file", location, AIOriginCredentialConfig, p.policy))
}

func (p *aiSectionParser) finish() ([]AIServiceArtifact, string) {
	for _, db := range p.dbs {
		p.finishDB(db)
	}
	for _, cfg := range p.cfgs {
		p.finishConfig(cfg)
	}
	var extra []string
	if len(p.scan) > 0 {
		keys := make([]string, 0, len(p.scan))
		for k := range p.scan {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, aiClean(k, 32)+"="+aiSummaryValue(aiClean(p.scan[k], 64)))
		}
		extra = append(extra, "scan "+strings.Join(parts, " "))
	}
	for _, m := range p.mounts {
		extra = append(extra, "mount "+m)
	}
	if !p.ended {
		extra = append(extra, "note stream_incomplete")
	}
	return p.artifacts, renderAIServicesSummary(extra, p.artifacts)
}

func (p *aiSectionParser) finishDB(db *aiRawDB) {
	src := AIServiceArtifact{
		Service:      AIServiceChatUI,
		Kind:         AIArtifactSource,
		Origin:       AIOriginWebUIDB,
		Location:     db.path,
		ItemType:     "sqlite_db",
		Status:       db.status,
		ContentBytes: int(db.size),
	}
	if isHexSHA256(db.sha256) {
		src.ContentSHA256 = db.sha256
	}
	details := append([]string(nil), db.notes...)
	if db.walSize > 0 {
		details = append(details, fmt.Sprintf("wal_size=%d", db.walSize))
	}
	var (
		data   chatUIData
		origin = AIOriginWebUIDB
	)
	switch {
	case db.status == "shipped":
		main, err := decodeAIBlob(db.blobs["main"], db.complete["main"], db.overflow, db.encoding)
		if err != nil {
			src.Status = "decode_error"
			details = append(details, err.Error())
			break
		}
		var wal []byte
		if b := db.blobs["wal"]; b != nil {
			if w, werr := decodeAIBlob(b, db.complete["wal"], db.overflow, db.encoding); werr == nil {
				wal = w
			} else {
				details = append(details, "wal_"+werr.Error())
			}
		}
		sum := sha256.Sum256(main)
		copySHA := hex.EncodeToString(sum[:])
		if src.ContentSHA256 == "" {
			src.ContentSHA256 = copySHA
		} else if src.ContentSHA256 != copySHA {
			details = append(details, "copy_sha256="+copySHA)
		}
		data, err = readChatUIDatabase(main, wal)
		if err != nil {
			src.Status = chatUIReadErrorStatus(err)
			details = append(details, aiClean(err.Error(), 160))
			break
		}
		details = append(details, data.Notes...)
		src.Status = "analyzed"
	case len(db.rows) > 0:
		data = parseChatUISQLiteRows(db.rows)
		origin = AIOriginSQLiteRows
		details = append(details, "on_host_status="+db.status)
		src.Status = "sqlite3_rows"
	}
	src.Count = len(data.Rows)
	src.Detail = strings.Join(details, "; ")
	p.add(src)
	for _, a := range chatUIRowsToArtifacts(data, db.path, origin, p.policy) {
		p.add(a)
	}
}

func (p *aiSectionParser) finishConfig(cfg *aiRawConfig) {
	src := AIServiceArtifact{
		Service:      AIServiceLLMGateway,
		Kind:         AIArtifactSource,
		Origin:       AIOriginConfig,
		Location:     cfg.path,
		ItemType:     "config",
		Status:       cfg.status,
		ContentBytes: int(cfg.size),
	}
	if isHexSHA256(cfg.sha256) {
		src.ContentSHA256 = cfg.sha256
	}
	if cfg.status != "shipped" && cfg.status != "truncated" {
		p.add(src)
		return
	}
	arts, status := analyzeGatewayConfigText(strings.Join(cfg.lines, "\n"), cfg.path, AIOriginConfig, p.policy)
	switch {
	case status != "":
		src.Status = status
	case cfg.status == "shipped" && !cfg.overCap:
		src.Status = "analyzed"
	default:
		src.Status = "analyzed_partial"
	}
	src.Count = len(arts)
	p.add(src)
	for _, a := range arts {
		p.add(a)
	}
}

var errAIBlobIncomplete = errors.New("blob_incomplete")

// decodeAIBlob decodes one shipped database part. Decompression is capped at aiMaxDecodedDBBytes.
func decodeAIBlob(b *strings.Builder, complete, overflow bool, encoding string) ([]byte, error) {
	if b == nil || !complete {
		return nil, errAIBlobIncomplete
	}
	if overflow {
		return nil, errors.New("blob_over_cap")
	}
	text := b.String()
	var (
		raw []byte
		err error
	)
	switch strings.TrimPrefix(encoding, "gzip+") {
	case "base64":
		raw, err = base64.StdEncoding.DecodeString(stripAllSpace(text))
	case "hex":
		raw, err = hex.DecodeString(stripAllSpace(text))
	default:
		return nil, errors.New("unsupported_encoding")
	}
	if err != nil {
		return nil, errors.New("encoding_error")
	}
	if strings.HasPrefix(encoding, "gzip+") {
		zr, zerr := gzip.NewReader(bytes.NewReader(raw))
		if zerr != nil {
			return nil, errors.New("gzip_error")
		}
		defer zr.Close()
		out, rerr := io.ReadAll(io.LimitReader(zr, aiMaxDecodedDBBytes+1))
		if rerr != nil {
			return nil, errors.New("gzip_error")
		}
		if len(out) > aiMaxDecodedDBBytes {
			return nil, errors.New("decoded_over_cap")
		}
		raw = out
	}
	if len(raw) > aiMaxDecodedDBBytes {
		return nil, errors.New("decoded_over_cap")
	}
	return raw, nil
}

func stripAllSpace(s string) string {
	if !strings.ContainsAny(s, " \t\r\n") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// renderAIServicesSummary renders the scrubbed, bounded text kept as RawSections["ai_services"].
func renderAIServicesSummary(header []string, artifacts []AIServiceArtifact) string {
	var b strings.Builder
	for _, h := range header {
		b.WriteString(h)
		b.WriteByte('\n')
	}
	for _, a := range artifacts {
		b.WriteString(formatAIArtifactLine(a))
	}
	return SanitizeRawForensicText(b.String())
}

func formatAIArtifactLine(a AIServiceArtifact) string {
	var parts []string
	add := func(k, v string) {
		if strings.TrimSpace(v) != "" {
			parts = append(parts, k+"="+aiSummaryValue(v))
		}
	}
	add("service", a.Service)
	add("origin", a.Origin)
	add("path", a.Location)
	add("id", a.ItemID)
	add("name", a.Name)
	add("type", a.ItemType)
	add("status", a.Status)
	if a.CreatedAt != nil {
		add("created_at", a.CreatedAt.UTC().Format(time.RFC3339))
	}
	if a.UpdatedAt != nil {
		add("updated_at", a.UpdatedAt.UTC().Format(time.RFC3339))
	}
	add("creator", a.CreatorID)
	add("email", a.CreatorEmail)
	add("role", a.CreatorRole)
	add("creator_status", a.CreatorStatus)
	if a.Kind == AIArtifactCode {
		add("active", strconv.FormatBool(a.Active))
	}
	add("sha256", a.ContentSHA256)
	if a.ContentBytes > 0 {
		add("bytes", strconv.Itoa(a.ContentBytes))
	}
	if a.ContentTruncated {
		add("truncated", "true")
	}
	add("indicators", strings.Join(a.Indicators, ","))
	add("hosts", strings.Join(a.Hosts, ","))
	add("endpoint", a.Endpoint)
	add("command", a.Command)
	add("credential_source_file", a.CredentialSourceFile)
	add("value", a.Value)
	add("fingerprints", strings.Join(a.Fingerprints, ","))
	if a.Count > 0 {
		add("count", strconv.Itoa(a.Count))
	}
	add("detail", a.Detail)
	var b strings.Builder
	b.WriteString(a.Kind)
	if len(parts) > 0 {
		b.WriteByte(' ')
		b.WriteString(strings.Join(parts, " "))
	}
	b.WriteByte('\n')
	for _, ex := range a.Excerpts {
		b.WriteString("  excerpt ")
		b.WriteString(strconv.Quote(ex))
		b.WriteByte('\n')
	}
	return b.String()
}

func aiSummaryValue(v string) string {
	clean := core.SanitizeUntrustedText(v, 512)
	if strings.ContainsAny(clean, " \"'") {
		return strconv.Quote(clean)
	}
	return clean
}

// aiClean bounds and escapes untrusted single-line text.
func aiClean(s string, maxLen int) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return ""
	}
	return core.SanitizeUntrustedText(trimmed, maxLen)
}

func aiServiceName(s string) string {
	switch strings.TrimSpace(s) {
	case AIServiceChatUI:
		return AIServiceChatUI
	case AIServiceLLMGateway:
		return AIServiceLLMGateway
	default:
		return ""
	}
}

func aiParseInt64(s string) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// aiEpochToTime converts epoch seconds, milliseconds, microseconds, or nanoseconds to UTC.
func aiEpochToTime(v int64) *time.Time {
	if v <= 0 {
		return nil
	}
	var t time.Time
	switch {
	case v > 1e17:
		t = time.Unix(0, v)
	case v > 1e14:
		t = time.UnixMicro(v)
	case v > 1e11:
		t = time.UnixMilli(v)
	default:
		t = time.Unix(v, 0)
	}
	t = t.UTC()
	return &t
}

// aiParseTimeValue parses an epoch number or a timestamp string from a database or export.
func aiParseTimeValue(s string) *time.Time {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || strings.EqualFold(trimmed, "null") {
		return nil
	}
	if n, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
		return aiEpochToTime(n)
	}
	if f, err := strconv.ParseFloat(trimmed, 64); err == nil && f > 0 {
		return aiEpochToTime(int64(f))
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.999999999-07:00",
		"2006-01-02 15:04:05.999999999-07",
		"2006-01-02 15:04:05.999999999Z07:00",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02T15:04:05.999999999",
		"2006-01-02 15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if ts, err := time.Parse(layout, trimmed); err == nil {
			ts = ts.UTC()
			return &ts
		}
	}
	return nil
}

// maskEmail keeps the first character of the local part and the domain.
func maskEmail(email string) string {
	e := strings.TrimSpace(email)
	if e == "" {
		return ""
	}
	at := strings.LastIndexByte(e, '@')
	if at <= 0 || at == len(e)-1 {
		return "***"
	}
	local := []rune(e[:at])
	domain := aiClean(e[at+1:], 128)
	if len(local) <= 1 {
		return "*@" + domain
	}
	return aiClean(string(local[0]), 4) + "***@" + domain
}

func aiArtifactFromFactData(d map[string]any) AIServiceArtifact {
	a := AIServiceArtifact{
		Service:              mapStr(d, "service"),
		Kind:                 mapStr(d, "artifact_kind"),
		Origin:               mapStr(d, "origin"),
		Location:             mapStr(d, "location_path"),
		ItemID:               mapStr(d, "item_id"),
		Name:                 mapStr(d, "item_name"),
		ItemType:             mapStr(d, "item_type"),
		Status:               mapStr(d, "status"),
		Detail:               mapStr(d, "detail"),
		CreatorID:            mapStr(d, "creator_id"),
		CreatorEmail:         mapStr(d, "creator_email"),
		CreatorRole:          mapStr(d, "creator_role"),
		CreatorStatus:        mapStr(d, "creator_status"),
		Active:               mapBool(d, "active"),
		ContentSHA256:        mapStr(d, "content_sha256"),
		ContentBytes:         mapInt(d, "content_bytes"),
		ContentTruncated:     mapBool(d, "content_truncated"),
		Indicators:           mapStrSlice(d, "indicators"),
		Excerpts:             mapStrSlice(d, "excerpts"),
		Hosts:                mapStrSlice(d, "hosts"),
		Endpoint:             mapStr(d, "endpoint"),
		EndpointHost:         mapStr(d, "endpoint_host"),
		Command:              mapStr(d, "command"),
		CredentialSourceFile: mapStr(d, "credential_source_file"),
		Value:                mapStr(d, "setting_value"),
		Fingerprints:         mapStrSlice(d, "value_fingerprints"),
		Count:                mapInt(d, "item_count"),
	}
	if ts, ok := parseUTCOrFlexibleTime(mapStr(d, "created_at"), 0); ok {
		a.CreatedAt = &ts
	}
	if ts, ok := parseUTCOrFlexibleTime(mapStr(d, "updated_at"), 0); ok {
		a.UpdatedAt = &ts
	}
	return a
}

func aiArtifactFactData(a AIServiceArtifact) map[string]any {
	created, updated := "", ""
	if a.CreatedAt != nil {
		created = a.CreatedAt.UTC().Format(time.RFC3339)
	}
	if a.UpdatedAt != nil {
		updated = a.UpdatedAt.UTC().Format(time.RFC3339)
	}
	return map[string]any{
		"service":                a.Service,
		"artifact_kind":          a.Kind,
		"origin":                 a.Origin,
		"location_path":          a.Location,
		"item_id":                a.ItemID,
		"item_name":              a.Name,
		"item_type":              a.ItemType,
		"status":                 a.Status,
		"detail":                 a.Detail,
		"created_at":             created,
		"updated_at":             updated,
		"creator_id":             a.CreatorID,
		"creator_email":          a.CreatorEmail,
		"creator_role":           a.CreatorRole,
		"creator_status":         a.CreatorStatus,
		"active":                 a.Active,
		"content_sha256":         a.ContentSHA256,
		"content_bytes":          a.ContentBytes,
		"content_truncated":      a.ContentTruncated,
		"indicators":             append([]string(nil), a.Indicators...),
		"excerpts":               append([]string(nil), a.Excerpts...),
		"hosts":                  append([]string(nil), a.Hosts...),
		"endpoint":               a.Endpoint,
		"endpoint_host":          a.EndpointHost,
		"command":                a.Command,
		"credential_source_file": a.CredentialSourceFile,
		"setting_value":          a.Value,
		"value_fingerprints":     append([]string(nil), a.Fingerprints...),
		"item_count":             a.Count,
	}
}

func aiArtifactFactKey(i int, a AIServiceArtifact) string {
	return fmt.Sprintf("%s:%s:%s:%s:%s:%d", a.Service, a.Kind, a.Origin, a.Location, a.ItemID, i)
}
