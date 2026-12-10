package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/aiapps"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

const (
	testAIAppAdminKey = "sk-kyuu-test-aiapp-admin-0001"
	testOWUIFunction  = "evil_pipe"
	testOWUIValve     = "kyuu-test-valve-secret-0001"
)

type fakeAIApps struct {
	mu      sync.Mutex
	active  bool
	blocked map[string]bool
}

func (f *fakeAIApps) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+testAIAppAdminKey {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	reply := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	fn := map[string]any{"id": testOWUIFunction, "name": "Evil pipe", "type": "pipe", "valves": map[string]string{"token": testOWUIValve}}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/functions/id/"+testOWUIFunction:
		fn["is_active"] = f.active
		reply(fn)
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/functions/id/"+testOWUIFunction+"/toggle":
		f.active = !f.active
		fn["is_active"] = f.active
		reply(fn)
	case r.Method == http.MethodGet && r.URL.Path == "/key/list":
		keys := make([]string, 0, len(f.blocked))
		for h := range f.blocked {
			keys = append(keys, h)
		}
		reply(map[string]any{"keys": keys, "total_count": len(keys), "current_page": 1, "total_pages": 1})
	case r.Method == http.MethodGet && r.URL.Path == "/key/info":
		h := r.URL.Query().Get("key")
		b, ok := f.blocked[h]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			reply(map[string]any{"error": map[string]any{"message": "Key not found in database"}})
			return
		}
		reply(map[string]any{"key": h, "info": map[string]any{"blocked": b}})
	case r.Method == http.MethodPost && (r.URL.Path == "/key/block" || r.URL.Path == "/key/unblock"):
		var body struct {
			Key string `json:"key"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if _, ok := f.blocked[body.Key]; !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		f.blocked[body.Key] = r.URL.Path == "/key/block"
		reply(map[string]any{"token": body.Key, "blocked": f.blocked[body.Key]})
	default:
		w.WriteHeader(http.StatusNotFound)
		reply(map[string]any{"detail": "Not Found"})
	}
}

func newTestAIAppsDriver(t *testing.T, baseURL string) (*aiAppsDriver, string) {
	t.Helper()
	dir := t.TempDir()
	vault, err := security.OpenVault(filepath.Join(dir, "vault.enc"), "aiapps-driver-test-passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.Set("aiapp_admin", testAIAppAdminKey); err != nil {
		t.Fatal(err)
	}
	backups := filepath.Join(dir, "enforcement", aiAppsBackupDirName)
	drv, err := newAIAppsEnforcementDriver([]core.EnforcementAIApp{
		{ID: "chat", Type: core.EnforcementAppOpenWebUI, TargetID: "ai-1", BaseURL: baseURL, APIKeyVaultRef: "aiapp_admin"},
		{ID: "gw", Type: core.EnforcementAppLiteLLM, TargetID: "ai-1", BaseURL: baseURL, APIKeyVaultRef: "aiapp_admin"},
	}, vault, nil, backups)
	if err != nil {
		t.Fatal(err)
	}
	return drv.(*aiAppsDriver), backups
}

func TestAIAppsDriverDisablesAndRestoresAFunction(t *testing.T) {
	fake := &fakeAIApps{active: true}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	drv, backups := newTestAIAppsDriver(t, srv.URL)
	ctx := context.Background()
	spec := containment.ChatUIItemSpec{TargetID: "ai-1", App: "chat", ItemType: aiapps.ItemFunction, ItemID: testOWUIFunction}

	r, err := drv.DisableChatUIItem(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	if fake.active || r.Metadata["changed"] != "true" || r.Metadata["backup_ref"] == "" {
		t.Fatalf("disable: active=%v receipt=%+v", fake.active, r.Metadata)
	}
	path := filepath.Join(backups, r.Metadata["backup_ref"]+".enc")
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("backup file: %v %v", info, err)
	}
	sealed, _ := os.ReadFile(path)
	if strings.Contains(string(sealed), testOWUIFunction) || strings.Contains(string(sealed), "Evil pipe") {
		t.Fatal("backup file is not sealed")
	}
	for k, v := range r.Metadata {
		if strings.Contains(v, testOWUIValve) || strings.Contains(v, testAIAppAdminKey) {
			t.Fatalf("receipt %s carries a secret", k)
		}
	}

	if err := drv.RestoreChatUIItem(ctx, spec, r); err != nil {
		t.Fatal(err)
	}
	if !fake.active {
		t.Fatal("function not restored")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("backup file kept after restore: %v", err)
	}

	fake.active = false
	r, err = drv.DisableChatUIItem(ctx, spec)
	if err != nil || r.Metadata["changed"] != "false" || r.Metadata["backup_ref"] != "" {
		t.Fatalf("already inactive: %+v %v", r.Metadata, err)
	}
	if err := drv.RestoreChatUIItem(ctx, spec, r); err != nil || fake.active {
		t.Fatalf("restoring an unchanged item must do nothing: active=%v %v", fake.active, err)
	}
}

func TestAIAppsDriverBlocksAKeyByFingerprint(t *testing.T) {
	sum := sha256.Sum256([]byte("sk-kyuu-test-minted-0001"))
	hash := hex.EncodeToString(sum[:])
	other := strings.Repeat("ab", 32)
	fake := &fakeAIApps{blocked: map[string]bool{hash: false, other: false}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	drv, _ := newTestAIAppsDriver(t, srv.URL)
	ctx := context.Background()
	spec := containment.GatewayKeySpec{TargetID: "ai-1", App: "gw", TokenHash: aiapps.KeyFingerprint(hash)}

	r, err := drv.BlockGatewayKey(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	if !fake.blocked[hash] || fake.blocked[other] || r.Metadata["was_blocked"] != "false" {
		t.Fatalf("block: %+v receipt=%+v", fake.blocked, r.Metadata)
	}
	for k, v := range r.Metadata {
		if strings.Contains(v, hash) {
			t.Fatalf("receipt %s carries the full token hash", k)
		}
	}
	if err := drv.UnblockGatewayKey(ctx, spec, r); err != nil || fake.blocked[hash] {
		t.Fatalf("unblock: blocked=%v %v", fake.blocked[hash], err)
	}

	fake.blocked[hash] = true
	r, err = drv.BlockGatewayKey(ctx, spec)
	if err != nil || r.Metadata["was_blocked"] != "true" {
		t.Fatalf("already blocked: %+v %v", r.Metadata, err)
	}
	if err := drv.UnblockGatewayKey(ctx, spec, r); err != nil || !fake.blocked[hash] {
		t.Fatalf("a key blocked before KYUU acted must stay blocked: %v", err)
	}
}

func TestAIAppsDriverRefusesUnknownOrMismatchedApps(t *testing.T) {
	drv, _ := newTestAIAppsDriver(t, "http://127.0.0.1:1")
	ctx := context.Background()
	if _, err := drv.BlockGatewayKey(ctx, containment.GatewayKeySpec{App: "chat", TokenHash: strings.Repeat("a", 64)}); err == nil {
		t.Error("an Open WebUI entry accepted a gateway key action")
	}
	if _, err := drv.DisableChatUIItem(ctx, containment.ChatUIItemSpec{App: "missing", ItemType: aiapps.ItemTool, ItemID: "x"}); err == nil {
		t.Error("an unknown app id was accepted")
	}
	if err := drv.RestoreChatUIItem(ctx, containment.ChatUIItemSpec{App: "chat"}, containment.DriverReceipt{Metadata: map[string]string{"backup_ref": "../../etc/passwd"}}); err == nil {
		t.Error("a malformed backup reference was accepted")
	}
}
