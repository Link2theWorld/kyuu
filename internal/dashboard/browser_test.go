package dashboard_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/dashboard"
)

// Use the same read-only HTTP handlers as kyuu serve, with an in-memory store.
// The browser never connects to a deployed KYUU instance. The extra script is
// served only by this test, as part of the same-origin app.js response.
func TestDashboardBrowser(t *testing.T) {
	if testing.Short() {
		t.Skip("browser integration")
	}
	var chrome string
	for _, name := range []string{"google-chrome", "chromium", "chromium-browser"} {
		if path, err := exec.LookPath(name); err == nil {
			chrome = path
			break
		}
	}
	if chrome == "" {
		t.Skip("Chrome or Chromium is not installed")
	}
	st, _, _ := seedTestStore(t)
	handler, err := dashboard.NewServer(dashboard.Config{
		Store: st,
		Now:   func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/assets/app.js" {
			w.Header().Set("Content-Type", "text/javascript")
			fmt.Fprintln(w, dashboard.EmbeddedAppJS())
			fmt.Fprint(w, browserChecks)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	defer srv.Close()

	for _, tc := range []struct {
		theme string
		width int
	}{
		{"light", 1360},
		{"dark", 390},
	} {
		t.Run(tc.theme, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, chrome, "--headless", "--disable-background-networking",
				"--disable-extensions", "--no-first-run", "--user-data-dir="+t.TempDir(),
				fmt.Sprintf("--window-size=%d,1024", tc.width),
				"--virtual-time-budget=12000", "--dump-dom", srv.URL+"/?theme="+tc.theme)
			out, err := cmd.CombinedOutput()
			if err != nil && os.Getenv("KYUU_DASHBOARD_SCREENSHOTS") == "" {
				msg := strings.ToLower(string(out))
				if strings.Contains(msg, "no usable sandbox") || strings.Contains(msg, "running as root without --no-sandbox") {
					t.Skip("no browser sandbox available")
				}
			}
			if err != nil || !strings.Contains(string(out), `data-review="passed"`) {
				if start := strings.Index(string(out), "<html"); start >= 0 {
					out = out[start:]
				}
				t.Fatalf("Chrome check %v: %s", err, out[:min(len(out), 2500)])
			}
		})
	}

	// Opt-in fixture renders for documentation maintainers.
	if dir := os.Getenv("KYUU_DASHBOARD_SCREENSHOTS"); dir != "" {
		if !filepath.IsAbs(dir) {
			t.Fatal("screenshot directory must be absolute")
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		preview := httptest.NewServer(handler)
		defer preview.Close()
		for _, theme := range []string{"light", "dark"} {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			path := filepath.Join(dir, "dashboard-"+theme+".png")
			cmd := exec.CommandContext(ctx, chrome, "--headless", "--disable-background-networking",
				"--disable-extensions", "--no-first-run", "--user-data-dir="+t.TempDir(),
				"--window-size=1360,1010", "--hide-scrollbars", "--screenshot="+path, preview.URL+"/?theme="+theme)
			out, err := cmd.CombinedOutput()
			cancel()
			if err != nil {
				t.Fatalf("screenshot: %v %s", err, out)
			}
		}
	}
}

const browserChecks = `
window.addEventListener("load", async function () {
  const root = document.documentElement;
  const get = sel => document.querySelector(sel);
  const check = (yes, message) => { if (!yes) throw new Error(message); };
  const checkWidth = () => check(root.scrollWidth <= root.clientWidth + 1, "overflow " + location.search);
  const visit = async (name, selector) => {
    const before = get("#view-content").firstElementChild;
    const link = name === "detail" ? ".finding-card-title a" : '.nav-tab[data-view="' + name + '"]';
    get(link).click();
    for (let n = 0; n < 200; n++) {
      if (!get("#view-content").hidden && get("#view-content").firstElementChild !== before) break;
      await new Promise(resolve => setTimeout(resolve, 20));
    }
    check(get(selector), "missing " + name);
    checkWidth();
  };
  try {
    check(get(".report-columns") && get(".finding-row") && get(".zt-law-item"), "initial report");
    checkWidth();
    const expected = new URLSearchParams(location.search).get("theme");
    check(root.dataset.theme === expected, "theme");
    const left = get(".priorities").getBoundingClientRect();
    const right = get(".score-panel").getBoundingClientRect();
    check(innerWidth <= 760 ? right.top >= left.bottom : right.left >= left.right, "column layout");
    get(".intrusion-header").click();
    check(get(".incident").open, "alert");
    checkWidth();
    get("#btn-appearance").click();
    check(!get("#appearance-backdrop").hidden, "appearance");
    get("#btn-close-sheet").click();
    await visit("findings", "#findings-search");
    const field = get("#findings-search");
    field.value = "redis";
    field.dispatchEvent(new Event("input"));
    check(document.querySelectorAll(".finding-card").length === 1, "filter");
    await visit("detail", ".page-header [data-view-link]");
    check(get(".remediation-block .copy-cmd-btn"), "detail");
    await visit("traps", ".diff-box");
    await visit("recon", ".recon-chart-svg");
    await visit("overview", ".score-panel");
    check(get(".finding-row") && get(".zt-law-item"), "refreshed report");
    root.dataset.review = "passed";
  } catch (error) {
    root.dataset.review = String(error);
  }
});
`
