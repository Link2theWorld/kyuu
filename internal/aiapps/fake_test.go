package aiapps

// Fakes of the Open WebUI and LiteLLM endpoints this package calls. Their
// behaviour follows the upstream sources (open-webui backend/open_webui/
// routers/{tools,functions}.py, utils/auth.py; litellm proxy/management_
// endpoints/key_management_endpoints.py). All data is synthetic.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const (
	testAdminKey  = "sk-kyuu-test-admin-0123456789abcdef"
	testMasterKey = "sk-kyuu-test-master-fedcba9876543210"
	testAdminUser = "u-admin-kyuu-test"

	owuiInvalidToken = "Your session has expired or the token is invalid. Please sign in again."
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func detail(s string) map[string]any { return map[string]any{"detail": s} }

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// --- Open WebUI -------------------------------------------------------------

type owuiFlavor int

const (
	owui05  owuiFlavor = iota // 0.5.x: no bearer -> 403; unknown tool/function -> 401 NOT_FOUND
	owui06                    // 0.6.x: no bearer -> 401; otherwise as 0.5.x
	owui07                    // 0.7.x: unknown tool -> 404; GET tool adds user/write_access
	owui08                    // 0.8-0.12: access_grants instead of access_control
	owui013                   // >= 0.13: tools carry is_active and have /toggle
)

func (f owuiFlavor) String() string {
	return [...]string{"0.5.x", "0.6.x", "0.7.x", "0.8-0.12", "0.13+"}[f]
}

type fakeFunction struct {
	ID, UserID, Name, Type, Content string
	IsActive, IsGlobal              bool
	CreatedAt, UpdatedAt            int64
}

type fakeTool struct {
	ID, UserID, Name, Content, Description string
	AccessControl                          any // nil = public (null); map = object
	Valves                                 map[string]any
	IsActive                               bool
	CreatedAt, UpdatedAt                   int64
}

type fakeOWUI struct {
	mu             sync.Mutex
	flavor         owuiFlavor
	apiKey         string
	userID         string
	admin          bool
	apiKeysAllowed bool
	clock          int64
	functions      map[string]*fakeFunction
	tools          map[string]*fakeTool
	reqs           []string
	auth           []string
	createFails    bool // create answers 400 as if the tool code failed to import
}

func newFakeOWUI(flavor owuiFlavor) *fakeOWUI {
	return &fakeOWUI{
		flavor: flavor, apiKey: testAdminKey, userID: testAdminUser, admin: true, apiKeysAllowed: true,
		clock: 1_800_000_000, functions: map[string]*fakeFunction{}, tools: map[string]*fakeTool{},
	}
}

func (f *fakeOWUI) start(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return srv
}

func (f *fakeOWUI) tick() int64 { f.clock++; return f.clock }

// set changes the fake's configuration under its lock.
func (f *fakeOWUI) set(change func(*fakeOWUI)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(f)
}

func (f *fakeOWUI) addFunction(fn fakeFunction) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn.CreatedAt, fn.UpdatedAt = f.tick(), f.tick()
	f.functions[fn.ID] = &fn
}

func (f *fakeOWUI) addTool(tl fakeTool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	tl.CreatedAt, tl.UpdatedAt = f.tick(), f.tick()
	f.tools[tl.ID] = &tl
}

func (f *fakeOWUI) function(id string) (fakeFunction, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn, ok := f.functions[id]
	if !ok {
		return fakeFunction{}, false
	}
	return *fn, true
}

func (f *fakeOWUI) tool(id string) (fakeTool, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	tl, ok := f.tools[id]
	if !ok {
		return fakeTool{}, false
	}
	return *tl, true
}

func (f *fakeOWUI) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.reqs...)
}

func (f *fakeOWUI) countMethod(method string) int {
	n := 0
	for _, r := range f.requests() {
		if strings.HasPrefix(r, method+" ") {
			n++
		}
	}
	return n
}

// Open WebUI recomputes specs and manifest from the source on create; the
// fake derives them deterministically so a faithful restore reproduces them.
func fakeSpecs(content string) []any {
	return []any{map[string]any{"name": "run", "description": "sha:" + sha256Hex(content)[:12]}}
}

func fakeMeta(tl *fakeTool) map[string]any {
	return map[string]any{"description": tl.Description, "manifest": map[string]any{"version": sha256Hex(tl.Content)[:8]}}
}

func (f *fakeOWUI) functionJSON(fn *fakeFunction) map[string]any {
	return map[string]any{
		"id": fn.ID, "user_id": fn.UserID, "name": fn.Name, "type": fn.Type, "content": fn.Content,
		"meta":      map[string]any{"description": "synthetic", "manifest": map[string]any{}},
		"is_active": fn.IsActive, "is_global": fn.IsGlobal, "updated_at": fn.UpdatedAt, "created_at": fn.CreatedAt,
	}
}

func (f *fakeOWUI) toolJSON(tl *fakeTool) map[string]any {
	m := map[string]any{
		"id": tl.ID, "user_id": tl.UserID, "name": tl.Name, "content": tl.Content,
		"specs": fakeSpecs(tl.Content), "meta": fakeMeta(tl), "updated_at": tl.UpdatedAt, "created_at": tl.CreatedAt,
	}
	switch f.flavor {
	case owui05, owui06:
		m["access_control"] = tl.AccessControl
	case owui07:
		m["access_control"], m["user"], m["write_access"] = tl.AccessControl, nil, true
	case owui08:
		m["access_grants"], m["user"], m["write_access"] = []any{}, nil, true
	case owui013:
		m["access_grants"], m["is_active"], m["write_access"], m["version_id"] = []any{}, tl.IsActive, true, nil
	}
	return m
}

func (f *fakeOWUI) toolResponse(tl *fakeTool) map[string]any {
	m := f.toolJSON(tl)
	delete(m, "content")
	delete(m, "specs")
	return m
}

func (f *fakeOWUI) notFound(w http.ResponseWriter, toolGet bool) {
	if toolGet && f.flavor >= owui07 {
		writeJSON(w, http.StatusNotFound, detail(owuiNotFound))
		return
	}
	writeJSON(w, http.StatusUnauthorized, detail(owuiNotFound))
}

func (f *fakeOWUI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, r.Method+" "+r.URL.Path)
	f.auth = append(f.auth, r.Header.Get("Authorization"))

	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	switch {
	case !ok || token == "":
		status := http.StatusUnauthorized
		if f.flavor == owui05 {
			status = http.StatusForbidden
		}
		writeJSON(w, status, detail("Not authenticated"))
		return
	case strings.HasPrefix(token, "sk-") && !f.apiKeysAllowed:
		writeJSON(w, http.StatusForbidden, detail(owuiAPIKeyNotAllowed))
		return
	case token != f.apiKey:
		writeJSON(w, http.StatusUnauthorized, detail(owuiInvalidToken))
		return
	}

	segs := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/"), "/")
	is := func(method, pattern string) bool {
		p := strings.Split(pattern, "/")
		if r.Method != method || len(p) != len(segs) || !strings.HasPrefix(r.URL.Path, "/api/v1/") {
			return false
		}
		for i := range p {
			if p[i] != "*" && p[i] != segs[i] {
				return false
			}
		}
		return true
	}

	switch {
	case is(http.MethodGet, "functions/id/*"), is(http.MethodPost, "functions/id/*/toggle"):
		if !f.admin {
			writeJSON(w, http.StatusUnauthorized, detail(owuiAccessProhibited))
			return
		}
		fn := f.functions[segs[2]]
		if fn == nil {
			f.notFound(w, false)
			return
		}
		if r.Method == http.MethodPost {
			fn.IsActive, fn.UpdatedAt = !fn.IsActive, f.tick()
		}
		writeJSON(w, http.StatusOK, f.functionJSON(fn))

	case is(http.MethodGet, "tools/id/*"):
		tl := f.tools[segs[2]]
		if tl == nil {
			f.notFound(w, true)
			return
		}
		writeJSON(w, http.StatusOK, f.toolJSON(tl))

	case is(http.MethodGet, "tools/id/*/valves"):
		tl := f.tools[segs[2]]
		if tl == nil {
			f.notFound(w, false)
			return
		}
		if tl.Valves == nil {
			writeJSON(w, http.StatusOK, map[string]any{})
			return
		}
		writeJSON(w, http.StatusOK, tl.Valves)

	case is(http.MethodDelete, "tools/id/*/delete"):
		if f.tools[segs[2]] == nil {
			f.notFound(w, false)
			return
		}
		delete(f.tools, segs[2])
		writeJSON(w, http.StatusOK, true)

	case is(http.MethodPost, "tools/create"):
		var form struct {
			ID      string `json:"id"`
			Name    string `json:"name"`
			Content string `json:"content"`
			Meta    struct {
				Description string `json:"description"`
			} `json:"meta"`
			AccessControl json.RawMessage `json:"access_control"`
		}
		if json.NewDecoder(r.Body).Decode(&form) != nil {
			writeJSON(w, http.StatusUnprocessableEntity, detail("invalid body"))
			return
		}
		if !isCanonicalToolID(strings.ToLower(form.ID)) {
			writeJSON(w, http.StatusBadRequest, detail("Only alphanumeric characters and underscores are allowed in the id"))
			return
		}
		id := strings.ToLower(form.ID)
		if f.tools[id] != nil {
			writeJSON(w, http.StatusBadRequest, detail(owuiIDTaken))
			return
		}
		if f.createFails {
			writeJSON(w, http.StatusBadRequest, detail("[ERROR: No module named 'kyuu_fixture_secret_dep']"))
			return
		}
		// create rewrites imports (utils/plugin.py replace_imports); 0.8+ ToolForm
		// has access_grants only, so access_control is ignored there.
		content := form.Content
		for _, r := range [][2]string{{"from utils", "from open_webui.utils"}, {"from apps", "from open_webui.apps"},
			{"from main", "from open_webui.main"}, {"from config", "from open_webui.config"}} {
			content = strings.ReplaceAll(content, r[0], r[1])
		}
		tl := &fakeTool{ID: id, UserID: f.userID, Name: form.Name, Content: content, Description: form.Meta.Description}
		if f.flavor < owui08 && len(form.AccessControl) > 0 && string(form.AccessControl) != "null" {
			var ac map[string]any
			_ = json.Unmarshal(form.AccessControl, &ac)
			tl.AccessControl = ac
		}
		tl.IsActive, tl.CreatedAt, tl.UpdatedAt = true, f.tick(), f.tick()
		f.tools[id] = tl
		writeJSON(w, http.StatusOK, f.toolResponse(tl))

	case is(http.MethodPost, "tools/id/*/valves/update"):
		tl := f.tools[segs[2]]
		if tl == nil {
			f.notFound(w, false)
			return
		}
		var v map[string]any
		_ = json.NewDecoder(r.Body).Decode(&v)
		for k, val := range v {
			if val == nil {
				delete(v, k)
			}
		}
		tl.Valves, tl.UpdatedAt = v, f.tick()
		writeJSON(w, http.StatusOK, v)

	case f.flavor == owui013 && is(http.MethodPost, "tools/id/*/toggle"):
		tl := f.tools[segs[2]]
		if tl == nil {
			writeJSON(w, http.StatusNotFound, detail(owuiNotFound))
			return
		}
		tl.IsActive, tl.UpdatedAt = !tl.IsActive, f.tick()
		writeJSON(w, http.StatusOK, f.toolResponse(tl))

	case r.Method == http.MethodGet:
		// Open WebUI's SPA mount answers unknown GETs with index.html.
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<!doctype html><title>Open WebUI</title>"))
	default:
		writeJSON(w, http.StatusMethodNotAllowed, detail("Method Not Allowed"))
	}
}

// --- LiteLLM ------------------------------------------------------------------

type litellmFlavor int

const (
	litellm147  litellmFlavor = iota // < 1.48: no /key/block or /key/unblock
	litellm155                       // 1.48-1.74.7: any non-sk- value is used as the hash; unknown key on block -> 500
	litellm1113                      // >= 1.74.9 / 1.113: format check, 404 on unknown key, status, deleted archive
)

func (f litellmFlavor) String() string { return [...]string{"1.47", "1.55", "1.113"}[f] }

type fakeKey struct {
	KeyName, Alias, UserID, TeamID, CreatedBy string
	Blocked                                   *bool
	Expires                                   *string
	Metadata                                  map[string]any
}

type fakeLiteLLM struct {
	mu        sync.Mutex
	flavor    litellmFlavor
	masterKey string
	keys      map[string]*fakeKey // by hash
	deleted   map[string]*fakeKey
	reqs      []string
	sentKeys  []string // every key value received, from query or body
	changedBy []string
}

func newFakeLiteLLM(flavor litellmFlavor) *fakeLiteLLM {
	return &fakeLiteLLM{flavor: flavor, masterKey: testMasterKey, keys: map[string]*fakeKey{}, deleted: map[string]*fakeKey{}}
}

func (f *fakeLiteLLM) start(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return srv
}

// addKey stores a key the way LiteLLM does (by SHA-256 of the raw key) and
// returns that hash.
func (f *fakeLiteLLM) addKey(raw string, k fakeKey) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	h := sha256Hex(raw)
	k.KeyName = "sk-..." + raw[len(raw)-4:]
	f.keys[h] = &k
	return h
}

func (f *fakeLiteLLM) key(h string) fakeKey {
	f.mu.Lock()
	defer f.mu.Unlock()
	return *f.keys[h]
}

func (f *fakeLiteLLM) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.reqs...)
}

// received returns the key values and litellm-changed-by headers seen so far.
func (f *fakeLiteLLM) received() (keys, changedBy []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.sentKeys...), append([]string(nil), f.changedBy...)
}

func litellmError(w http.ResponseWriter, status int, typ, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{
		"message": msg, "type": typ, "param": "key", "code": http.StatusText(status),
	}})
}

func (f *fakeLiteLLM) info(k *fakeKey) map[string]any {
	m := map[string]any{
		"key_name": k.KeyName, "key_alias": k.Alias, "spend": 0.42, "max_budget": nil, "models": []any{},
		"user_id": k.UserID, "team_id": k.TeamID, "blocked": k.Blocked, "expires": k.Expires, "metadata": k.Metadata,
	}
	if f.flavor >= litellm155 {
		m["created_by"] = k.CreatedBy
	}
	if f.flavor == litellm1113 {
		m["status"] = "active"
		if k.Blocked != nil && *k.Blocked {
			m["status"] = "revoked"
		}
	}
	return m
}

func (f *fakeLiteLLM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, r.Method+" "+r.URL.Path)
	if r.Header.Get("Authorization") != "Bearer "+f.masterKey {
		litellmError(w, http.StatusUnauthorized, "auth_error", "Authentication Error, Invalid proxy server token passed.")
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/key/info":
		key := r.URL.Query().Get("key")
		f.sentKeys = append(f.sentKeys, key)
		h := key
		if strings.HasPrefix(key, "sk-") {
			h = sha256Hex(key)
		}
		if k := f.keys[h]; k != nil {
			writeJSON(w, http.StatusOK, map[string]any{"key": key, "info": f.info(k)})
			return
		}
		if k := f.deleted[h]; k != nil && f.flavor == litellm1113 {
			info := f.info(k)
			info["status"] = "deleted"
			writeJSON(w, http.StatusOK, map[string]any{"key": key, "info": info})
			return
		}
		litellmError(w, http.StatusNotFound, "not_found_error", "Key not found in database")

	case r.Method == http.MethodPost && (r.URL.Path == "/key/block" || r.URL.Path == "/key/unblock"):
		if f.flavor == litellm147 {
			writeJSON(w, http.StatusNotFound, detail("Not Found"))
			return
		}
		f.changedBy = append(f.changedBy, r.Header.Get("litellm-changed-by"))
		var body struct {
			Key string `json:"key"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.sentKeys = append(f.sentKeys, body.Key)
		if f.flavor == litellm1113 && !fakeIsValidAPIKey(body.Key) {
			litellmError(w, http.StatusBadRequest, "bad_request_error", "Invalid key format.")
			return
		}
		h := body.Key
		if strings.HasPrefix(h, "sk-") {
			h = sha256Hex(h)
		}
		k := f.keys[h]
		if k == nil {
			if f.flavor == litellm1113 {
				litellmError(w, http.StatusNotFound, "not_found_error", "Key not found.")
			} else {
				litellmError(w, http.StatusInternalServerError, "None", "Record to update not found.")
			}
			return
		}
		blocked := r.URL.Path == "/key/block"
		k.Blocked = &blocked
		rec := f.info(k)
		rec["token"] = h
		writeJSON(w, http.StatusOK, rec)

	case r.Method == http.MethodGet && r.URL.Path == "/key/list" && f.flavor != litellm147:
		hashes := make([]string, 0, len(f.keys))
		for h := range f.keys {
			hashes = append(hashes, h)
		}
		sort.Strings(hashes)
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		size, _ := strconv.Atoi(r.URL.Query().Get("size"))
		if page < 1 || size < 1 || size > 100 {
			litellmError(w, http.StatusUnprocessableEntity, "bad_request_error", "invalid page or size")
			return
		}
		pages := (len(hashes) + size - 1) / size
		start, end := min((page-1)*size, len(hashes)), min(page*size, len(hashes))
		writeJSON(w, http.StatusOK, map[string]any{
			"keys": hashes[start:end], "total_count": len(hashes), "current_page": page, "total_pages": pages,
		})

	default:
		writeJSON(w, http.StatusNotFound, detail("Not Found"))
	}
}

// fakeIsValidAPIKey mirrors litellm.proxy.utils.is_valid_api_key (>= 1.74.9).
func fakeIsValidAPIKey(k string) bool {
	if len(k) < 3 || len(k) > 100 {
		return false
	}
	if rest, ok := strings.CutPrefix(k, "sk-"); ok {
		return rest != "" && strings.Trim(rest, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") == ""
	}
	if len(k) != 64 {
		return false
	}
	_, err := hex.DecodeString(k)
	return err == nil
}
