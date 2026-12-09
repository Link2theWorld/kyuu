package forensics

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	aiExportMaxFileBytes = 64 << 20
	aiExportMaxDBBytes   = 1 << 30
	aiExportMaxRows      = 20000
	aiExportMaxFiles     = 256
)

// Export table kinds recognized by LoadAIServiceExport.
const (
	aiExportUsers      = "user_table"
	aiExportKeys       = "verification_token"
	aiExportModels     = "proxy_model_table"
	aiExportMCP        = "mcp_server_table"
	aiExportGuardrails = "guardrails_table"
	aiExportConfig     = "config_table"
	aiExportGateway    = "gateway_config"
	aiExportSQLite     = "sqlite_db"
)

// ErrAIExportPath reports an unusable --ai-export path.
var ErrAIExportPath = errors.New("forensics: ai export path must be a readable file or directory")

type aiExportFile struct {
	path string
	base string
	kind string
}

// AttachAIServiceExport analyzes an operator-provided, local, read-only export of LLM gateway
// tables (JSON, JSONL, or CSV), gateway config files, and chat UI SQLite databases, and adds the
// results to snap. Nothing on the target or in any service database is contacted or modified.
func AttachAIServiceExport(snap *Snapshot, exportPath string) error {
	return AttachAIServiceExportWithPolicy(snap, exportPath, DefaultAIServicePolicy())
}

// AttachAIServiceExportWithPolicy is AttachAIServiceExport with the out-of-band capture hosts of
// policy.
func AttachAIServiceExportWithPolicy(snap *Snapshot, exportPath string, policy AIServicePolicy) error {
	if snap == nil || strings.TrimSpace(exportPath) == "" {
		return nil
	}
	arts, notes, err := LoadAIServiceExportWithPolicy(exportPath, policy)
	if err != nil {
		return err
	}
	snap.AIServices = append(append([]AIServiceArtifact(nil), snap.AIServices...), arts...)
	sections := make(map[string]string, len(snap.RawSections)+1)
	for k, v := range snap.RawSections {
		sections[k] = v
	}
	existing := sections["ai_services"]
	if existing != "" && !strings.HasSuffix(existing, "\n") {
		existing += "\n"
	}
	sections["ai_services"] = existing + renderAIServicesSummary(notes, arts)
	snap.RawSections = sections
	return nil
}

// LoadAIServiceExport reads an export file or directory (one level) and returns artifacts and
// summary notes. Files are read with size and row caps; SQLite files are copied to a private
// temporary directory and opened read-only.
func LoadAIServiceExport(exportPath string) ([]AIServiceArtifact, []string, error) {
	return LoadAIServiceExportWithPolicy(exportPath, DefaultAIServicePolicy())
}

// LoadAIServiceExportWithPolicy is LoadAIServiceExport with the out-of-band capture hosts of policy.
func LoadAIServiceExportWithPolicy(exportPath string, policy AIServicePolicy) ([]AIServiceArtifact, []string, error) {
	root := strings.TrimSpace(exportPath)
	st, err := os.Stat(root)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrAIExportPath, err)
	}
	var paths []string
	if st.IsDir() {
		entries, err := os.ReadDir(root)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrAIExportPath, err)
		}
		for _, e := range entries {
			if e.Type().IsRegular() {
				paths = append(paths, filepath.Join(root, e.Name()))
			}
		}
		sort.Strings(paths)
		if len(paths) > aiExportMaxFiles {
			paths = paths[:aiExportMaxFiles]
		}
	} else if st.Mode().IsRegular() {
		paths = []string{root}
	} else {
		return nil, nil, ErrAIExportPath
	}

	var files []aiExportFile
	var notes []string
	for _, p := range paths {
		base := filepath.Base(p)
		kind := classifyAIExportFile(p)
		if kind == "" {
			if !strings.HasSuffix(strings.ToLower(base), "-wal") && !strings.HasSuffix(strings.ToLower(base), "-shm") {
				notes = append(notes, "export file="+aiSummaryValue(aiClean(base, 128))+" status=skipped")
			}
			continue
		}
		files = append(files, aiExportFile{path: p, base: base, kind: kind})
	}

	users := make(map[string]chatUIUser)
	haveUsers := false
	for _, f := range files {
		if f.kind != aiExportUsers {
			continue
		}
		rows, truncated, err := readAIExportRows(f.path)
		notes = append(notes, aiExportNote(f, len(rows), truncated, err))
		if err != nil {
			continue
		}
		haveUsers = true
		for _, r := range rows {
			id := aiRowStr(r, "user_id", "id")
			if id == "" {
				continue
			}
			users[id] = chatUIUser{ID: id, Email: aiRowStr(r, "user_email", "email"), Role: aiRowStr(r, "user_role", "role")}
		}
	}

	var out []AIServiceArtifact
	for _, f := range files {
		loc := "export:" + aiClean(f.base, 200)
		switch f.kind {
		case aiExportUsers:
			continue
		case aiExportSQLite:
			arts, note := loadAIExportSQLite(f, loc, policy)
			out = append(out, arts...)
			notes = append(notes, note)
			continue
		case aiExportGateway:
			text, err := readBoundedFile(f.path, aiMaxConfigBytes)
			if err != nil {
				notes = append(notes, aiExportNote(f, 0, false, err))
				continue
			}
			arts, status := analyzeGatewayConfigText(text, loc, AIOriginExport, policy)
			out = append(out, arts...)
			notes = append(notes, "export file="+aiSummaryValue(aiClean(f.base, 128))+" kind="+f.kind+" status="+defaultStr(status, "analyzed")+fmt.Sprintf(" artifacts=%d", len(arts)))
			continue
		}
		rows, truncated, err := readAIExportRows(f.path)
		notes = append(notes, aiExportNote(f, len(rows), truncated, err))
		if err != nil {
			continue
		}
		for _, r := range rows {
			if len(out) >= aiMaxArtifacts {
				break
			}
			out = append(out, aiExportRowArtifacts(f.kind, r, loc, users, haveUsers, policy)...)
		}
	}
	return out, notes, nil
}

func aiExportNote(f aiExportFile, rows int, truncated bool, err error) string {
	status := "analyzed"
	if err != nil {
		status = aiClean(err.Error(), 64)
	} else if truncated {
		status = "row_cap_reached"
	}
	return fmt.Sprintf("export file=%s kind=%s status=%s rows=%d", aiSummaryValue(aiClean(f.base, 128)), f.kind, status, rows)
}

func classifyAIExportFile(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	head := make([]byte, 4096)
	n, _ := io.ReadFull(f, head)
	f.Close()
	head = head[:n]
	if bytes.HasPrefix(head, sqliteMagic) {
		return aiExportSQLite
	}
	lower := strings.ToLower(filepath.Base(p))
	ext := filepath.Ext(lower)
	if ext == ".yaml" || ext == ".yml" {
		return aiExportGateway
	}
	if ext != ".json" && ext != ".jsonl" && ext != ".ndjson" && ext != ".csv" {
		return ""
	}
	switch {
	case strings.Contains(lower, "verificationtoken"):
		return aiExportKeys
	case strings.Contains(lower, "usertable"):
		return aiExportUsers
	case strings.Contains(lower, "proxymodeltable"):
		return aiExportModels
	case strings.Contains(lower, "mcpservertable"):
		return aiExportMCP
	case strings.Contains(lower, "guardrailstable"):
		return aiExportGuardrails
	case strings.Contains(lower, "litellm_config"):
		return aiExportConfig
	}
	if ext == ".json" && (bytes.Contains(head, []byte(`"model_list"`)) || bytes.Contains(head, []byte(`"general_settings"`)) || bytes.Contains(head, []byte(`"litellm_settings"`)) || bytes.Contains(head, []byte(`"mcp_servers"`))) {
		return aiExportGateway
	}
	return ""
}

func readBoundedFile(p string, maxBytes int64) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", errors.New("unreadable")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", errors.New("unreadable")
	}
	if int64(len(b)) > maxBytes {
		return "", errors.New("file_over_cap")
	}
	return string(b), nil
}

// readAIExportRows parses a JSON array, a JSON object holding a row array, JSONL, or CSV with a
// header row. Keys are lower-cased. At most aiExportMaxRows rows are returned.
func readAIExportRows(p string) ([]map[string]any, bool, error) {
	text, err := readBoundedFile(p, aiExportMaxFileBytes)
	if err != nil {
		return nil, false, err
	}
	data := bytes.TrimPrefix([]byte(text), []byte("\xef\xbb\xbf"))
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, false, nil
	}
	lowerKeys := func(m map[string]any) map[string]any {
		out := make(map[string]any, len(m))
		for k, v := range m {
			out[strings.ToLower(strings.TrimSpace(k))] = v
		}
		return out
	}
	var rows []map[string]any
	truncated := false
	addRow := func(m map[string]any) bool {
		if len(rows) >= aiExportMaxRows {
			truncated = true
			return false
		}
		rows = append(rows, lowerKeys(m))
		return true
	}
	switch trimmed[0] {
	case '[':
		var arr []map[string]any
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&arr); err != nil {
			return nil, false, errors.New("parse_error")
		}
		for _, m := range arr {
			if !addRow(m) {
				break
			}
		}
		return rows, truncated, nil
	case '{':
		var obj map[string]any
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&obj); err == nil && !dec.More() {
			for _, key := range []string{"rows", "data", "items", "records"} {
				if arr, ok := obj[key].([]any); ok {
					for _, item := range arr {
						if m, ok := item.(map[string]any); ok && !addRow(m) {
							break
						}
					}
					return rows, truncated, nil
				}
			}
			addRow(obj)
			return rows, truncated, nil
		}
		sc := bufio.NewScanner(bytes.NewReader(trimmed))
		sc.Buffer(make([]byte, 0, 64*1024), aiExportMaxFileBytes)
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			var m map[string]any
			d := json.NewDecoder(bytes.NewReader(line))
			d.UseNumber()
			if err := d.Decode(&m); err != nil {
				return nil, false, errors.New("parse_error")
			}
			if !addRow(m) {
				break
			}
		}
		if err := sc.Err(); err != nil {
			return nil, false, errors.New("parse_error")
		}
		return rows, truncated, nil
	default:
		r := csv.NewReader(bytes.NewReader(trimmed))
		r.FieldsPerRecord = -1
		r.LazyQuotes = true
		header, err := r.Read()
		if err != nil {
			return nil, false, errors.New("parse_error")
		}
		for {
			rec, err := r.Read()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, false, errors.New("parse_error")
			}
			m := make(map[string]any, len(header))
			for i, h := range header {
				if i < len(rec) {
					m[h] = rec[i]
				}
			}
			if !addRow(m) {
				break
			}
		}
		return rows, truncated, nil
	}
}

func aiRowStr(r map[string]any, keys ...string) string {
	for _, k := range keys {
		v, ok := r[k]
		if !ok || v == nil {
			continue
		}
		if s := strings.TrimSpace(aiAsString(v)); s != "" {
			return s
		}
	}
	return ""
}

func aiRowValue(r map[string]any, key string) any {
	v := r[key]
	if s, ok := v.(string); ok {
		if m := aiAsMap(s); m != nil {
			return m
		}
		if l := aiAsList(s); l != nil {
			return l
		}
	}
	return normalizeAIConfigValue(v, 0)
}

func aiCreatorStatus(id string, users map[string]chatUIUser, haveUsers bool) (string, string, string) {
	if !haveUsers {
		return AICreatorUnverified, "", ""
	}
	if u, ok := users[id]; ok {
		return AICreatorListed, maskEmail(u.Email), aiClean(u.Role, 32)
	}
	return AICreatorUnlisted, "", ""
}

func aiExportRowArtifacts(kind string, r map[string]any, loc string, users map[string]chatUIUser, haveUsers bool, policy AIServicePolicy) []AIServiceArtifact {
	base := AIServiceArtifact{Service: AIServiceLLMGateway, Origin: AIOriginExport, Location: loc}
	created := aiParseTimeValue(aiRowStr(r, "created_at", "createdat"))
	updated := aiParseTimeValue(aiRowStr(r, "updated_at", "updatedat"))
	creator := aiClean(aiRowStr(r, "created_by", "createdby"), 128)
	stamp := func(a AIServiceArtifact) AIServiceArtifact {
		a.CreatedAt, a.UpdatedAt = created, updated
		if creator != "" {
			a.CreatorID = creator
			a.CreatorStatus, a.CreatorEmail, a.CreatorRole = aiCreatorStatus(creator, users, haveUsers)
		}
		return a
	}
	switch kind {
	case aiExportKeys:
		tok := aiRowStr(r, "token")
		owner := aiClean(aiRowStr(r, "user_id"), 128)
		a := base
		a.Kind = AIArtifactVirtualKey
		a.ItemType = "virtual_key"
		if tok != "" {
			fp := aiValueFingerprint(tok)
			a.ItemID = "token_" + strings.TrimPrefix(fp, "sha256:")
			a.Fingerprints = []string{fp}
		}
		a.Name = aiClean(SanitizeRawForensicText(defaultStr(aiRowStr(r, "key_alias"), aiRowStr(r, "key_name"))), 128)
		a.Active = !aiTruthyString(aiRowStr(r, "blocked"))
		if creator == "" {
			creator = owner
		}
		a = stamp(a)
		if a.CreatorID == "" {
			a.CreatorID = "unknown"
			a.CreatorStatus = AICreatorUnlisted
			if !haveUsers {
				a.CreatorStatus = AICreatorUnverified
			}
		}
		var detail []string
		if owner != "" {
			detail = append(detail, "owner="+owner)
		}
		if team := aiClean(aiRowStr(r, "team_id"), 128); team != "" {
			detail = append(detail, "team="+team)
		}
		a.Detail = strings.Join(detail, " ")
		return []AIServiceArtifact{a}
	case aiExportModels:
		params := aiAsMap(aiRowValue(r, "litellm_params"))
		name := aiClean(aiRowStr(r, "model_name"), 128)
		id := aiClean(defaultStr(aiRowStr(r, "model_id"), name), 128)
		var out []AIServiceArtifact
		for _, key := range []string{"api_base", "base_url"} {
			raw := strings.TrimSpace(aiAsString(params[key]))
			if raw == "" {
				continue
			}
			a := gatewayModelRoute(base, "ProxyModelTable."+id+"."+key, name, aiProviderPrefix(aiAsString(params["model"])), raw)
			if a.Status == "unparsed" {
				a.Status = "unparsed_or_encrypted"
			}
			out = append(out, stamp(a))
		}
		w := newAIConfigWalker(base, policy)
		w.walk(params, "ProxyModelTable."+id+".litellm_params", 1)
		for _, a := range w.out {
			out = append(out, stamp(a))
		}
		return out
	case aiExportMCP:
		m := map[string]any{
			"command":   aiRowValue(r, "command"),
			"args":      aiRowValue(r, "args"),
			"url":       aiRowStr(r, "url"),
			"transport": aiRowStr(r, "transport"),
		}
		name := defaultStr(aiRowStr(r, "server_name"), defaultStr(aiRowStr(r, "alias"), aiRowStr(r, "server_id")))
		a := base
		a.Kind = AIArtifactMCPServer
		a.ItemID = "MCPServerTable." + aiClean(defaultStr(aiRowStr(r, "server_id"), name), 128)
		a.Name = aiClean(name, 128)
		return []AIServiceArtifact{stamp(fillMCPArtifact(a, m, policy))}
	case aiExportGuardrails:
		params := aiAsMap(aiRowValue(r, "litellm_params"))
		name := aiClean(aiRowStr(r, "guardrail_name"), 128)
		id := aiClean(defaultStr(aiRowStr(r, "guardrail_id"), name), 128)
		var out []AIServiceArtifact
		if ref := aiAsString(params["guardrail"]); isAICustomModuleRef(ref) {
			a := base
			a.Kind = AIArtifactCustomCode
			a.ItemType = "guardrail_module"
			a.ItemID = "GuardrailsTable." + id
			a.Name = name
			a.Value = aiClean(ref, 256)
			out = append(out, stamp(a))
		}
		w := newAIConfigWalker(base, policy)
		w.walk(params, "GuardrailsTable."+id+".litellm_params", 1)
		for _, a := range w.out {
			if a.Name == "" {
				a.Name = name
			}
			out = append(out, stamp(a))
		}
		return out
	case aiExportConfig:
		name := aiRowStr(r, "param_name")
		if name == "" {
			return nil
		}
		val := aiRowValue(r, "param_value")
		arts := analyzeGatewayConfigMap(map[string]any{name: val}, loc, AIOriginExport, policy)
		for i := range arts {
			arts[i] = stamp(arts[i])
		}
		return arts
	}
	return nil
}

func loadAIExportSQLite(f aiExportFile, loc string, policy AIServicePolicy) ([]AIServiceArtifact, string) {
	src := AIServiceArtifact{
		Service:  AIServiceChatUI,
		Kind:     AIArtifactSource,
		Origin:   AIOriginExport,
		Location: loc,
		ItemType: "sqlite_db",
	}
	dir, dbPath, hasWAL, err := copyChatUIDatabaseFile(f.path, aiExportMaxDBBytes)
	if err != nil {
		src.Status = aiClean(err.Error(), 64)
		return []AIServiceArtifact{src}, aiExportNote(f, 0, false, err)
	}
	defer os.RemoveAll(dir)
	if st, err := os.Stat(dbPath); err == nil {
		src.ContentBytes = int(st.Size())
	}
	if sum, err := aiSHA256File(dbPath); err == nil {
		src.ContentSHA256 = sum
	}
	data, err := readChatUIDatabaseFile(dbPath, hasWAL)
	if err != nil {
		src.Status = chatUIReadErrorStatus(err)
		return []AIServiceArtifact{src}, aiExportNote(f, 0, false, errors.New(src.Status))
	}
	src.Status = "analyzed"
	src.Count = len(data.Rows)
	src.Detail = strings.Join(data.Notes, "; ")
	out := []AIServiceArtifact{src}
	out = append(out, chatUIRowsToArtifacts(data, loc, AIOriginExport, policy)...)
	return out, aiExportNote(f, len(data.Rows), false, nil)
}

func aiSHA256File(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
