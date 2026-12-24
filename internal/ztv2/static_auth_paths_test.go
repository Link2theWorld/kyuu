package ztv2

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestStaticAuthNamesAMissingPath(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(conf, []byte("server { location /admin { proxy_pass http://127.0.0.1:9000; } }"), 0o600); err != nil {
		t.Fatal(err)
	}
	collect := func(paths ...string) ([]core.Fact, error) {
		return NewStaticAuthCollector(StaticAuthCollectorConfig{Paths: paths}).Collect(context.Background(), core.TargetConfig{ID: "app"})
	}
	if facts, err := collect(conf); err != nil || len(facts) == 0 {
		t.Fatalf("%d facts, %v", len(facts), err)
	}
	missing := filepath.Join(dir, "nginx.cnf")
	if _, err := collect(conf, missing); err == nil || !strings.Contains(err.Error(), missing) {
		t.Errorf("with a wrong path: %v", err)
	}
}
