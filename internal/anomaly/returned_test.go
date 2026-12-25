package anomaly

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// An address that was blocked goes to somebody else after a while. Only a request that no visitor sends counts against it.
func TestOneRequestIsEnoughAfterABlock(t *testing.T) {
	for request, attack := range map[string]bool{
		"GET /.env 404":                    true,
		"GET /static/..%2f..%2fapp.py 404": true,
		"GET / 200":                        false,
		"GET /old-page 404":                false,
		"GET /docs 404":                    false,
		"GET /docs/.env 200":               false,
		"POST /login 401":                  false,
		"GET /favicon.ico 404":             false,
		"GET /search?q=drop+table 200":     false,
	} {
		f := strings.Fields(request)
		status := map[string]int{"200": 200, "401": 401, "404": 404}[f[2]]
		path := filepath.Join(t.TempDir(), "access.log")
		lines := accessLine("198.51.100.7", noon, f[0]+" "+f[1], status) + "\n" + accessLine("198.51.100.8", noon.Add(time.Second), f[0]+" "+f[1], status) + "\n"
		if err := os.WriteFile(path, []byte(lines), 0o600); err != nil {
			t.Fatal(err)
		}
		var got []string
		w, err := NewLogTailWatcher(LogTailWatcherConfig{
			AccessLogPaths: []string{path}, Clock: func() time.Time { return noon },
			BlockedBefore: func(context.Context) (map[string]bool, error) { return map[string]bool{"198.51.100.7": true}, nil },
			OnAnomaly: func(_ context.Context, ev AnomalyEvent) {
				if ev.Severity.Weight() >= core.RiskHigh.Weight() {
					got = append(got, ev.SourceIP)
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Drain(context.Background()); err != nil {
			t.Fatal(err)
		}
		want := []string(nil)
		if attack {
			want = []string{"198.51.100.7"}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: attacks from %v, want %v", request, got, want)
		}
	}
}
