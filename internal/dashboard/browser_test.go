package dashboard_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
)

// Use the same HTTP handlers as kyuu serve, with an in-memory store. The extra script is served only by
// this test, as part of the same-origin app.js response.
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
	hostile := core.ComputeFingerprint("secrets.env_leak", "host-04", "x")
	if _, err := st.UpsertPartialScanFindings(context.Background(), []core.Finding{{
		ID: hostile, Fingerprint: hostile, RuleID: "secrets.env_leak", Severity: core.RiskCritical, Status: core.StatusNew,
		Title:         `<img src=x onerror="document.title='owned'">`,
		Asset:         core.Asset{ID: "host-04", Host: `h"><svg onload=alert(1)>`, Scope: core.AssetScopeHost},
		AIExplanation: `<script>document.title='owned'</script>`,
		FirstSeenAt:   fixedNow, LastSeenAt: fixedNow,
	}}, fixedNow, func(core.Finding) bool { return true }); err != nil {
		t.Fatal(err)
	}
	readOnly, err := dashboard.NewServer(dashboard.Config{Store: st, Now: func() time.Time { return fixedNow }})
	if err != nil {
		t.Fatal(err)
	}

	empty := func(audit string) func(*testing.T) dashboard.Config {
		return func(t *testing.T) dashboard.Config {
			return dashboard.Config{Store: openEmptyStore(t), Now: func() time.Time { return fixedNow }, FirstAudit: func() string { return audit }}
		}
	}
	for _, tc := range []struct {
		name   string
		query  string
		width  int
		chat   bool
		config func(*testing.T) dashboard.Config
	}{
		{name: "light", query: "theme=light&lang=zh", width: 1360},
		{name: "phone-dark", query: "theme=dark&lang=en", width: 500},
		{name: "blocked-storage", query: "theme=light&lang=ja&storage=blocked", width: 1360},
		{name: "empty", query: "lang=ko", width: 1360, config: empty("")},
		{name: "first-audit", query: "lang=zh", width: 1360, config: empty(dashboard.AuditRunning)},
		{name: "stopped-audit", query: "lang=en&theme=dark", width: 500, config: func(t *testing.T) dashboard.Config {
			cfg := consoleConfig(openEmptyStore(t), "web-1")
			stopAudit(t, cfg.Store)
			return cfg
		}},
		{name: "partly-read", query: "lang=zh", width: 1360, config: missedConfig},
		{name: "partly-read-phone", query: "lang=ja&theme=dark", width: 500, config: missedConfig},
		{name: "never-read", query: "lang=en", width: 500, config: func(t *testing.T) dashboard.Config {
			return consoleConfig(openEmptyStore(t), "web-1", "web-2")
		}},
		{name: "chat", query: "lang=zh", width: 1360, chat: true},
		{name: "chat-phone", query: "lang=ja&theme=dark", width: 500, chat: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			handler := readOnly
			switch {
			case tc.chat:
				handler, _ = newConsoleServer(t, &stubChat{}, &stubConsoleController{
					// Raw server text without a code must never reach the page.
					failNextCall: errors.New("containment: raw server text"),
					blocked:      func(rec core.EnforcementRecord, _ string) string { return rec.Receipts["blocked"] },
				}, browserActions()...)
			case tc.config != nil:
				var err error
				if handler, err = dashboard.NewServer(tc.config(t)); err != nil {
					t.Fatal(err)
				}
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v1/stream":
					// End the stream so headless Chromium's virtual time never waits for it.
					w.WriteHeader(http.StatusNoContent)
				case "/assets/app.js":
					w.Header().Set("Content-Type", "text/javascript")
					_, _ = fmt.Fprintln(w, dashboard.EmbeddedScripts()["app.js"])
					_, _ = fmt.Fprint(w, browserChecks)
				case "/assets/i18n.js": // runs before app.js reads storage
					w.Header().Set("Content-Type", "text/javascript")
					_, _ = fmt.Fprintln(w, dashboard.EmbeddedScripts()["i18n.js"])
					_, _ = fmt.Fprint(w, browserStorageSetup)
				default:
					handler.ServeHTTP(w, r)
				}
			}))
			defer srv.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, chrome, "--headless", "--disable-background-networking",
				"--disable-extensions", "--no-first-run", "--user-data-dir="+t.TempDir(),
				fmt.Sprintf("--window-size=%d,1024", tc.width),
				"--virtual-time-budget=20000", "--dump-dom", srv.URL+"/?"+tc.query)
			out, err := cmd.CombinedOutput()
			if err != nil {
				msg := strings.ToLower(string(out))
				if strings.Contains(msg, "no usable sandbox") || strings.Contains(msg, "running as root without --no-sandbox") {
					t.Skip("no browser sandbox available")
				}
			}
			if err != nil || !strings.Contains(string(out), `data-review="passed"`) {
				if start := strings.Index(string(out), "<html"); start >= 0 {
					out = out[start:]
				}
				t.Fatalf("Chrome check %v: %s", err, out[:min(len(out), 600)])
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
		preview := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/stream" {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			readOnly.ServeHTTP(w, r)
		}))
		defer preview.Close()
		for _, theme := range []string{"light", "dark"} {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			path := filepath.Join(dir, "dashboard-"+theme+".png")
			cmd := exec.CommandContext(ctx, chrome, "--headless", "--disable-background-networking",
				"--disable-extensions", "--no-first-run", "--user-data-dir="+t.TempDir(),
				"--window-size=1360,1010", "--hide-scrollbars", "--virtual-time-budget=4000", "--screenshot="+path, preview.URL+"/?lang=en&theme="+theme)
			out, err := cmd.CombinedOutput()
			cancel()
			if err != nil {
				t.Fatalf("screenshot: %v %s", err, out)
			}
		}
	}
}

// browserActions holds one pending action for each code that explains why it cannot be approved, and one that can be.
func browserActions() []core.EnforcementRecord {
	pending := func(kind, subject, candidate, blocked string) core.EnforcementRecord {
		return core.EnforcementRecord{Kind: kind, TargetID: "host-02", Subject: subject, Candidate: candidate, Status: core.EnforcementPending, Receipts: map[string]string{"blocked": blocked}}
	}
	waf := `{"name":"kyuu auto-defense: internal name","predicate":{"source_cidrs":["198.51.100.44/32"]}}`
	return []core.EnforcementRecord{
		pending("block_source", "198.51.100.40", "", ""),
		pending("block_source", "198.51.100.41", "", dashboard.CodeNoRuntime),
		pending("block_source", "198.51.100.42", "", dashboard.CodeNoHostChannel),
		pending("block_source", "198.51.100.43", "", dashboard.CodeNoChannel),
		pending("block_source", "198.51.100.45", "", dashboard.CodePaused),
		pending("waf_rule", "kyuu auto-defense: internal name", waf, dashboard.CodeNoEdge),
		pending("waf_rule", "kyuu auto-defense: internal name", waf, dashboard.CodeNoLocalWAF),
		pending("waf_rule", "kyuu auto-defense: internal name", waf, dashboard.CodeNoWAFModify),
		pending("waf_rule", "kyuu auto-defense: internal name", "{", dashboard.CodeNoApprover),
	}
}

const browserStorageSetup = `
if (new URLSearchParams(location.search).get("storage") === "blocked") {
  Object.defineProperty(window, "localStorage", { get() { throw new DOMException("Storage access denied", "SecurityError"); } });
}
`

// Runs inside app.js, so it can see the module's own state.
const browserChecks = `
(async () => {
  const root = document.documentElement;
  const get = (sel) => document.querySelector(sel);
  const all = (sel) => [...document.querySelectorAll(sel)];
  const check = (yes, message) => { if (!yes) throw new Error(message); };
  const until = async (test, message) => {
    for (let n = 0; n < 250; n++) {
      if (test()) return;
      await new Promise((done) => setTimeout(done, 20));
    }
    throw new Error("timed out: " + message);
  };
  const sound = (where) => {
    check(root.scrollWidth <= root.clientWidth + 1, "overflow on " + where + " " + root.scrollWidth + ">" + root.clientWidth);
    check(!/undefined|NaN|\[object|\{\w+\}/.test(document.body.innerText), "broken text on " + where + ": " + document.body.innerText.match(/.{0,30}(undefined|NaN|\[object|\{\w+\}).{0,30}/)?.[0]);
    check(!all("#page button, #top button").some((b) => !b.innerText.trim() && !b.ariaLabel), "unnamed button on " + where);
    check(!get("img[src=x], svg[onload], main script") && document.title !== "owned", "injected markup on " + where);
    for (const line of unsure() ? ["heroSafe", "noAlerts", "scoreHigh"] : []) {
      check(!get("#page").innerText.includes(t(line)), line + " although not everything was checked, on " + where);
    }
  };
  const visit = async (page) => {
    get('.nav a[href="#' + page + '"]').click();
    await until(() => document.body.dataset.page === page, page);
    sound(page + " " + ui.lang);
  };
  window.addEventListener("error", (e) => { root.dataset.review = "error: " + e.message; });
  try {
    await until(() => document.body.dataset.page, "first render");
    const query = new URLSearchParams(location.search);
    check(root.dataset.theme === (query.get("theme") || "light"), "theme");
    check(root.lang.startsWith(query.get("lang")), "language " + root.lang);
    const logo = get(".brand img.mark.beat");
    await logo.decode();
    check(logo.naturalWidth > 0, "logo");
    check(getComputedStyle(logo).animationName === "beat" || matchMedia("(prefers-reduced-motion: reduce)").matches, "heartbeat");

    for (const { id } of LANGS) {
      get('[data-menu="lang"]').click();
      get('[data-lang="' + id + '"]').click();
      check(ui.lang === id, "switch to " + id);
      for (const page of PAGES) await visit(page);
    }
    const before = ui.theme;
    get("[data-theme-toggle]").click();
    check(root.dataset.theme !== before, "theme switch");
    if (query.get("storage") !== "blocked") check(localStorage.kyuuTheme === ui.theme && localStorage.kyuuLang === ui.lang, "choices are not kept");

    await visit("alerts");
    if (d.alerts.length) {
      get('[data-urgency="soon"]').click();
      check(all("#page .rows > li").length === d.alerts.filter((a) => a.u === "soon").length, "urgency filter");
      get('[data-urgency="all"]').click();
      for (const a of d.alerts) {
        get('button[data-open="' + a.id + '"]').click();
        const parts = [a.cmd, a.confirm, a.undo].filter((x) => x?.length).map((x) => x.join("\n"));
        check(all("#page .more .cmd pre").map((x) => x.textContent).join() === parts.join(), "commands of " + a.id);
        const said = all("#page .more .note p").map((x) => x.textContent);
        const notes = [...(a.before || []), ...(a.after || [])];
        check(said.length === notes.length + (a.ai ? 1 : 0), "sentences of " + a.id);
        for (const n of notes) check(said.some((x) => Object.values(n.args || [n.text]).every((v) => x.includes(v))), "sentence " + n.code);
        check(!all("#page .more .note p").some((x) => x.children.length), "a sentence is markup");
      }
      sound("open alert");
    }
    await visit("overview");
    check(!!get(".hero.intr") === !!d.intrusion, "intrusion card");
    const misses = missed();
    const lead = { running: "firstCheck", failed: "firstCheckFailed" }[d.audit]
      || (misses.length ? (d.missed.length ? "heroMissedAny" : "heroMissed") : d.audit === "none" && "noServers");
    check(!lead || get(".hero h2").textContent === t(lead, { n: misses.length }), "first card: " + get(".hero h2").textContent);
    await visit("assets");
    for (const m of misses) check(get("#page").innerText.includes(m.id), m.id + " is not among the servers");

    await visit("chat");
    if (!d.interactive) check(!get("#saybox") && !get("[data-hand]"), "read-only page offers controls");
    else {
      get('[data-ask="q1"]').click();
      await until(() => all("#log .me").length === 1, "message");
      sound("conversation");
      check(get("#log .says p").textContent.includes("<img"), "raw text");
      get('[data-agent="surface"]').click();
      await until(() => get(".tools li")?.textContent.includes("audit_surface_exposure"), "tools");
      const box = get("#saybox");
      box.value = "busy";
      box.dispatchEvent(new Event("input", { bubbles: true }));
      get("[data-send]").click();
      await until(() => !$("tip").hidden, "refusal");
      check($("tip").textContent === t("chatBusy"), "refusal: " + $("tip").textContent);
      check(get("#saybox").value === "busy", "the refused message was lost");

      // Losing the connection and getting it back changes the header, not the text box.
      const network = window.fetch;
      const typing = get("#saybox");
      typing.focus();
      typing.setSelectionRange(2, 2);
      window.fetch = () => Promise.reject(new TypeError("no connection"));
      await refresh();
      check(get("#top .pill")?.textContent === t("offline"), "the header does not show the lost connection");
      window.fetch = network;
      await refresh();
      check(!get("#top .pill"), "the header still shows the lost connection");
      check(get("#saybox") === typing && document.activeElement === typing, "the header took the place of the text box");
      check(typing.value === "busy" && typing.selectionStart === 2, "the text or the caret moved: " + typing.value + " " + typing.selectionStart);
      get("[data-theme-toggle]").focus();
      window.fetch = () => Promise.reject(new TypeError("no connection"));
      await refresh();
      check(document.activeElement === get("[data-theme-toggle]"), "a button in the header lost the focus");
      window.fetch = network;
      await refresh();

      // Text typed while a message is on its way stays in the box, and the caret stays in the text.
      let deliver;
      window.fetch = (path, request) => (request ? new Promise((done) => { deliver = done; }).then(() => network(path, request)) : network(path, request));
      const type = (text, caret) => {
        typing.value = text;
        typing.setSelectionRange(caret, caret);
        typing.dispatchEvent(new Event("input", { bubbles: true }));
      };
      for (const [name, press] of [
        ["click", () => get("[data-send]").click()],
        ["enter", () => typing.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }))],
      ]) {
        type(name, name.length);
        press();
        type(name + " and more", name.length + 4);
        deliver();
        await until(() => get("#log .me").textContent === name, "slow message by " + name);
        check(get("#saybox").value === " and more", "draft after " + name + ": " + get("#saybox").value);
        check(get("#saybox").selectionStart === 4, "caret after " + name + ": " + get("#saybox").selectionStart);
        check(get("#saybox") === typing && document.activeElement === typing, "the text box was replaced after " + name);
        check($("tip").hidden, "the refusal is still shown after " + name);
      }
      // A change to the box breaks off an IME, so the sent text leaves when the IME is done.
      const compose = (kind) => typing.dispatchEvent(new CompositionEvent(kind, { bubbles: true }));
      type("sent", 4);
      get("[data-send]").click();
      compose("compositionstart");
      type("sent ni", 7);
      deliver();
      await until(() => get("#log .me").textContent === "sent", "slow message during a composition");
      check(typing.value === "sent ni", "the text box changed during a composition: " + typing.value);
      type("sent 你", 6);
      check(chat.draft === " 你", "draft during a composition: " + chat.draft);
      compose("compositionend");
      await until(() => typing.value === " 你", "the sent text to leave the box");
      check(chat.draft === " 你" && typing.selectionStart === 2, "draft after a composition: " + chat.draft + " " + typing.selectionStart);
      window.fetch = network;
      get('[data-menu="engine"]').click();
      get("[data-send]").click();
      await until(() => get("#log .me").textContent === "你", "message with an open menu");
      check(!get(".menu") && get("#saybox").value === "", "a send left the menu or the text");
      await visit("intrusions");
      get('[data-step="0"]').click();
      await until(() => get('[data-step="0"]').ariaPressed === "true", "step");
      await visit("protection");
      check(all("[data-mode]").length === 3, "blocking modes");
      const pending = d.actions.filter((a) => a.status === "pending");
      check(pending.length === 9, "pending actions " + pending.length);
      check(get('.nav [href="#protection"] .count')?.textContent === "9" && !get('.nav [href="#chat"] .count'), "the count is not next to the page with the actions");
      for (const { id } of LANGS) {
        get('[data-menu="lang"]').click();
        get('[data-lang="' + id + '"]').click();
        const lines = new Set();
        for (const a of pending) {
          const card = get('[data-verb="deny"][data-id="' + a.id + '"]').closest(".need");
          const line = card.querySelector("p").textContent;
          lines.add(line);
          check(!!card.querySelector('[data-verb="approve"]') === !a.approve_blocked, "approve button of " + a.approve_blocked);
          check(a.approve_blocked ? line === reason(a.approve_blocked, a) && line !== t("xFailed") : line === t("canUndo"), a.approve_blocked + ": " + line);
          check(!card.textContent.includes("internal name"), "internal rule name");
        }
        check(lines.size === pending.length, "two codes share a line in " + id);
        check(get("#page").innerText.includes(t("acWaf", { x: "198.51.100.44" })), "rule title in " + id);
        $("tip").hidden = true;
        get('[data-verb="approve"]').click();
        await until(() => !$("tip").hidden, "refused approval");
        check($("tip").textContent === t("xFailed"), "refused approval: " + $("tip").textContent);
      }
      sound("pending actions");
    }
    root.dataset.review ||= "passed";
  } catch (error) {
    root.dataset.review = String(error);
  }
})();
`
