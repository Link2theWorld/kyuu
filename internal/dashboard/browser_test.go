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
	"github.com/Link2theWorld/kyuu/internal/security"
)

// Use the same HTTP handlers as kyuu serve, with an in-memory store.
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
	if mac := "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"; chrome == "" {
		if _, err := os.Stat(mac); err == nil {
			chrome = mac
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

	empty := func(audits dashboard.Audits) func(*testing.T) dashboard.Config {
		return func(t *testing.T) dashboard.Config {
			return dashboard.Config{Store: openEmptyStore(t), Now: func() time.Time { return fixedNow }, Audits: audits}
		}
	}
	decoys := func(interactive bool) func(*testing.T) dashboard.Config {
		return func(t *testing.T) dashboard.Config {
			cfg := consoleConfig(openEmptyStore(t), "tokyo", "paris", "win1")
			for _, id := range []string{"tokyo", "paris", "win1"} {
				if _, err := cfg.Store.UpsertFacts(context.Background(), hostFacts(id, nil)); err != nil {
					t.Fatal(err)
				}
			}
			desk := decoyServers()
			cfg.LoginDecoys = desk.LoginDecoys
			if interactive {
				ledger, err := security.OpenLedger(filepath.Join(t.TempDir(), "ledger.jsonl"))
				if err != nil {
					t.Fatal(err)
				}
				cfg.Ledger = ledger
				cfg.EnableInteractive, cfg.Console, cfg.Chat, cfg.Servers = true, &stubConsoleController{}, &stubChat{}, desk
			}
			return cfg
		}
	}
	for _, tc := range []struct {
		name   string
		page   string
		query  string
		width  int
		chat   bool
		config func(*testing.T) dashboard.Config
	}{
		{name: "light", query: "theme=light&lang=zh", width: 1360},
		{name: "phone-dark", query: "theme=dark&lang=en", width: 500},
		{name: "blocked-storage", query: "theme=light&lang=ja&storage=blocked", width: 1360},
		{name: "empty", query: "lang=ko", width: 1360, config: empty(nil)},
		{name: "first-audit", query: "lang=zh", width: 1360, config: empty(&stubAudits{state: dashboard.AuditState{First: true}})},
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
		{name: "logs", query: "lang=zh", width: 1360, config: func(t *testing.T) dashboard.Config {
			st := openEmptyStore(t)
			if _, err := st.UpsertFacts(context.Background(), hostFacts("web-1", nil)); err != nil {
				t.Fatal(err)
			}
			logFindings(t, st)
			return consoleConfig(st, "web-1")
		}},
		{name: "decoys", query: "lang=zh", width: 1360, config: decoys(true)},
		{name: "decoys-phone", query: "lang=en&theme=dark", width: 500, config: decoys(true)},
		{name: "decoys-read-only", query: "lang=ko", width: 1360, config: decoys(false)},
		{name: "chat", query: "lang=zh", width: 1360, chat: true},
		{name: "chat-phone", query: "lang=ja&theme=dark", width: 500, chat: true},
		{name: "levels", page: "levels", query: "lang=zh", width: 1360, config: empty(nil)},
		{name: "levels-phone", page: "levels", query: "lang=ja&theme=dark", width: 500, config: empty(nil)},
		{name: "levels-blocked-storage", page: "levels", query: "lang=ko&storage=blocked", width: 1360, config: empty(nil)},
		{name: "levels-intrusion", page: "levels", query: "lang=en", width: 1360},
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
			srv := httptest.NewServer(withChecks(handler))
			defer srv.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, chrome, "--headless", "--disable-background-networking",
				"--disable-extensions", "--no-first-run", "--use-mock-keychain", "--user-data-dir="+t.TempDir(),
				fmt.Sprintf("--window-size=%d,1024", tc.width),
				"--virtual-time-budget=20000", "--dump-dom", srv.URL+"/"+tc.page+"?"+tc.query)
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
				"--disable-extensions", "--no-first-run", "--use-mock-keychain", "--user-data-dir="+t.TempDir(),
				"--window-size=1360,1010", "--hide-scrollbars", "--virtual-time-budget=4000", "--screenshot="+path, preview.URL+"/?lang=en&theme="+theme)
			out, err := cmd.CombinedOutput()
			cancel()
			if err != nil {
				t.Fatalf("screenshot: %v %s", err, out)
			}
		}
	}
}

// withChecks serves a console whose scripts end with the checks below.
func withChecks(console http.Handler) http.Handler {
	scripts := dashboard.EmbeddedScripts()
	checks := map[string]string{
		"/assets/i18n.js":        browserSetup, // runs before the page reads storage
		"/assets/app.js":         browserChecks,
		"/assets/levels/main.js": levelsChecks,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		check, ok := checks[r.URL.Path]
		switch {
		case ok:
			w.Header().Set("Content-Type", "text/javascript")
			_, _ = fmt.Fprintln(w, scripts[strings.TrimPrefix(r.URL.Path, "/assets/")]+"\n"+check)
		case r.URL.Path == "/api/v1/stream":
			// End the stream so headless Chromium's virtual time never waits for it.
			w.WriteHeader(http.StatusNoContent)
		default:
			console.ServeHTTP(w, r)
		}
	})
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

const browserSetup = `
if (new URLSearchParams(location.search).get("storage") === "blocked") {
  Object.defineProperty(window, "localStorage", { get() { throw new DOMException("Storage access denied", "SecurityError"); } });
}
if (location.pathname === "/levels") {
  // Virtual time does not wait for frames, so nobody walks.
  window.matchMedia = () => ({ matches: true });
  Element.prototype.animate = () => ({ finished: Promise.resolve(), cancel() {} });
}
`

const browserTools = `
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
  const drawn = (where) => {
    check(root.scrollWidth <= root.clientWidth + 1, "overflow on " + where + " " + root.scrollWidth + ">" + root.clientWidth);
    check(!/undefined|NaN|\[object|\{\w+\}/.test(document.body.innerText), "broken text on " + where + ": " + document.body.innerText.match(/.{0,30}(undefined|NaN|\[object|\{\w+\}).{0,30}/)?.[0]);
    check(!all("#page button, #top button").some((b) => !b.hidden && !b.innerText.trim() && !b.ariaLabel), "unnamed button on " + where);
  };
  window.addEventListener("error", (e) => { root.dataset.review = "error: " + e.message; });
`

// Runs inside levels/main.js: all five nights, the patrol, a hat, then the own server.
const levelsChecks = `
import { LANGS } from "../i18n.js";
import { VISITORS } from "./nights.js";
import { plain } from "./stage.js";
(async () => {` + browserTools + `
  window.addEventListener("error", (e) => { if (e.target.src) root.dataset.review = "no picture " + e.target.src; }, true);
  const press = (sel) => {
    check(get(sel) && !get(sel).disabled, "no " + sel);
    get(sel).click();
  };
  const goes = async (hash, to) => {
    location.hash = hash;
    await new Promise((done) => setTimeout(done, 20)); // the page hears of it in a task of its own
    await until(() => document.body.dataset.screen === to, hash + " to open " + to);
    drawn(hash + " in " + ui.lang);
  };
  // A round with the given number of wrong answers at its start. Returns how often the raccoon got in.
  const plays = async (id, wrong = 0) => {
    await until(() => location.hash === "#go-" + id && get("#answers button"), "round " + id);
    if (get("[data-tool]")) {
      drawn("the choice of a tool");
      press('[data-tool="torch"]');
      press("#torch");
      check(all("#answers button:disabled").length === 1, "the torch takes one wrong answer away");
    }
    let broke = 0;
    for (let n = 0; !get(".won"); n++) {
      const asked = id + ": " + get("#bubble").innerText;
      check(n < 20, "no end of " + asked);
      drawn(asked);
      check(all("#bubble h1 span").every((el) => getComputedStyle(el).backgroundColor === "rgba(0, 0, 0, 0)"), "a box behind the words: " + asked);
      const wide = all("#answers button, #bubble").find((el) => el.scrollWidth > el.clientWidth + 1);
      check(!wide, "too wide in " + asked + ": " + wide?.innerText + " " + wide?.scrollWidth + ">" + wide?.clientWidth);
      press(n < wrong ? '[data-a="1"]' : '[data-a="0"]');
      drawn("the answer to " + asked);
      press("#sheet [data-next]");
      if (!get("#answers.lost")) continue;
      broke += 1;
      press("#answers [data-next]");
    }
    drawn("the end of " + id);
    return broke;
  };
  try {
    await until(() => document.body.dataset.screen, "first screen");
    const query = new URLSearchParams(location.search);
    check(root.lang.startsWith(query.get("lang")) && root.dataset.theme === (query.get("theme") || "light"), "language or theme");
    if (d.intrusions.length) {
      for (const hash of ["", "#town", "#go-1-1", "#mine", "#nest", "#record"]) {
        await goes(hash, "stop");
        check(get('#page a[href="/#intrusions"]') && get("#page").innerText.includes(d.intrusions[0].host), "the way to the intrusion");
        check(!get(".town, .bird, .coon, .game, .poster, .tabs, .purse, dialog[open]"), "a piece of the game next to an intrusion");
        check(get("#page .btn").offsetHeight < 80 && innerWidth - get("#top").lastElementChild.getBoundingClientRect().right < 140, "the layout of the intrusion page");
      }
      root.dataset.review ||= "passed";
      return;
    }

    drawn("the start");
    press('.poster a[href="#go-1-1"]');
    for (const stop of STOPS) {
      if (stop.kind === "c") {
        await until(() => get("#box"), "chest " + stop.id);
        press("#box");
        await until(() => get("#on a"), "what is in the chest");
        drawn("chest " + stop.id);
        press("#on a");
        continue;
      }
      const wrong = { "1-1": 1, "1-2": 3 }[stop.id] || 0;
      check(await plays(stop.id, wrong) === (wrong === 3 ? 1 : 0), "how often he got in at " + stop.id);
      check(save.stars[stop.id] === [3, 2, 1, 1][wrong], "stars of " + stop.id + ": " + save.stars[stop.id]);
      press(".choices a");
      if (stop.kind !== "b") continue;
      check(save.cards.includes(stop.night.card), "the card of night " + stop.night.n);
      await until(() => document.body.dataset.screen === "town", "the town");
      drawn("the town after night " + stop.night.n);
      check(all(".light").length === stop.night.n, "the lights of the town");
      if (nextStop()) press(".node.ripe");
    }
    check(save.cards.length === NIGHTS.length * 2, "a chest without a new card");

    await goes("#go-1-c", "town"); // a chest opens once
    await goes("#patrol", "play");
    for (let n = 0; n < 5; n++) {
      const who = VISITORS.find((v) => plain(v.t) === get("#bubble h1").textContent);
      press('[data-call="' + (who.ok ? "pass" : "stop") + '"]');
      check(get("#score").textContent === String(n + 1), "a right call counts");
      await until(() => !get(".verdict.show"), "the next visitor");
    }

    save.feathers = 30;
    await goes("#nest", "nest");
    press('[data-hat="crown"]');
    check(!save.hat, "a hat that costs too much");
    press('[data-hat="nightcap"]');
    check(save.hat === "nightcap" && save.feathers === 0 && get("#perch .hat"), "the first hat");
    await goes("#cards", "cards");
    press("[data-card]");
    check(get(".trick.turned"), "the back of a card");

    await goes("#mine", "mine");
    check(get("#page .cmd pre").textContent === d.commands.init, "the command that connects a server");
    for (const { id } of LANGS) {
      press('[data-menu="lang"]');
      press('[data-lang="' + id + '"]');
      check(ui.lang === id, "switch to " + id);
      await goes("#town", "town");
      check(get(".town.safe") && all(".node.done").length === STOPS.length, "the town forgot a night");
      await goes("#mine", "mine");
    }
    if (query.get("storage") !== "blocked") check(JSON.parse(localStorage.kyuuLevels).stars["1-1"] === 2 && localStorage.kyuuLang === ui.lang, "the progress is not kept");
    root.dataset.review ||= "passed";
  } catch (error) {
    root.dataset.review = String(error);
  }
})();
`

// Runs inside app.js, so it can see the module's own state.
const browserChecks = `
import { LANGS } from "./i18n.js";
import { noteParts } from "./notes.js";
(async () => {` + browserTools + `
  const sound = (where) => {
    drawn(where);
    check(!!get('a[href="/levels"]') === !d.intrusion, "the link to the levels on " + where);
    check(!get("img[src=x], svg[onload], main script") && document.title !== "owned", "injected markup on " + where);
    for (const line of unsure(d) ? ["heroSafe", "noAlerts", "scoreHigh"] : []) {
      check(!get("#page").innerText.includes(t(line)), line + " although not everything was checked, on " + where);
    }
  };
  document.startViewTransition = null; // it waits for frames, and there are none in virtual time
  // One thing of a page has an address of its own.
  const open = async (address) => {
    location.hash = address;
    await until(() => [ui.page, ...ui.path].join("/") === address, address);
    sound(address + " " + ui.lang);
  };
  const visit = async (page) => {
    get('.nav a[href="#' + page + '"]').click();
    await until(() => document.body.dataset.page === page, page);
    sound(page + " " + ui.lang);
  };
  try {
    await until(() => document.body.dataset.page, "first render");
    const query = new URLSearchParams(location.search);
    check(root.dataset.theme === (query.get("theme") || "light"), "theme");
    check(root.lang.startsWith(query.get("lang")), "language " + root.lang);
    const logo = get(".brand img.mark.beat");
    // Not logo.decode(): virtual time runs out while a slow machine still decodes.
    await until(() => logo.complete && logo.naturalWidth > 0, "logo");
    check(getComputedStyle(logo).animationName === "beat" || matchMedia("(prefers-reduced-motion: reduce)").matches, "heartbeat");

    for (const { id } of LANGS) {
      get('[data-menu="lang"]').click();
      get('[data-lang="' + id + '"]').click();
      check(ui.lang === id, "switch to " + id);
      for (const page of PAGES) await visit(page);
    }
    await visit("alerts");
    const row = [...document.querySelectorAll("#page a.row")].at(-1);
    if (row) {
      row.focus();
      repaint();
      check(document.activeElement !== row && document.activeElement.getAttribute("href") === row.getAttribute("href"), "new data took the focus from a row");
    }
    const before = ui.theme;
    get("[data-theme-toggle]").click();
    check(root.dataset.theme !== before, "theme switch");
    if (query.get("storage") !== "blocked") check(localStorage.kyuuTheme === ui.theme && localStorage.kyuuLang === ui.lang, "choices are not kept");

    // The other way to work: a command line on every page.
    get('[data-habit="type"]').click();
    for (const page of PAGES) {
      await visit(page);
      check(!$("line").hidden && get("#line input").placeholder, "no command line on " + page);
    }
    get("#line input").focus();
    get("#line input").value = "?";
    get("#line input").dispatchEvent(new Event("input", { bubbles: true }));
    check(all(".hits button").length >= PAGES.length, "the commands");
    drawn("the commands");
    get('[data-habit="click"]').click();
    check($("line").hidden, "the command line stays");

    await visit("alerts");
    if (d.alerts.length) {
      get('[data-urgency="soon"]').click();
      check(all("#page .rows > li").length === d.alerts.filter((a) => a.u === "soon").length, "urgency filter");
      get('[data-urgency="soon"]').click();
      for (const a of d.alerts) {
        await open("alerts/" + a.id);
        const parts = (notes) => (notes || []).map((n) => noteParts(n, t.at, d.interactive && !!d.audits));
        const [before, after] = [parts(a.before), parts(a.after)];
        const run = (list) => list.map((x) => x[1]).filter(Boolean);
        const commands = [...run(before), a.cmd?.join("\n"), a.confirm?.join("\n"), ...run(after), a.again?.join("\n"), a.undo?.join("\n")].filter(Boolean);
        check(all("#page .more .cmd pre").map((x) => x.textContent).join() === commands.join(), "commands of " + a.id);
        const said = all("#page .more .note p").map((x) => x.textContent);
        const sentences = [...before, ...after].flatMap((x) => [x[0], x[2]]).filter(Boolean);
        check(said.length === sentences.length + (a.ai ? 1 : 0), "sentences of " + a.id);
        for (const x of sentences) check(said.includes(x), "sentence " + x);
        check(!all("#page .more .note p").some((x) => x.children.length), "a sentence is markup");
        check(!a.rule.startsWith("live.") || copy(a).title !== a.raw, "no copy for " + a.rule);
      }
      sound("open alert");
    }
    await visit("overview");
    check(!!get(".hero.intr") === !!d.intrusion, "intrusion card");
    const misses = missed(d);
    const lead = { running: "firstCheck", failed: "firstCheckFailed" }[d.audit]
      || (misses.length ? (d.missed.length ? "heroMissedAny" : "heroMissed") : d.audit === "none" && "noServers");
    check(!lead || get(".hero h2").textContent === t(lead, { n: misses.length }), "first card: " + get(".hero h2").textContent);
    await visit("assets");
    for (const m of misses) check(get("#page").innerText.includes(m.id), m.id + " is not among the servers");
    for (const link of all('#page a.spot').map((x) => x.hash.slice(1))) await open(link);

    if (d.login_decoys.length) {
      await visit("intrusions");
      check(!get(".lead.good") && get(".lead h2").textContent === t("decoysSome", { n: 1, m: 1 }), "a decoy that KYUU cannot see: " + get(".lead h2").textContent);
      check(all("#page .rows .mono").map((x) => x.textContent).join() === "/etc/default/nightly-copy,/etc/default/restic-mirror", "the decoy that KYUU cannot see is not first");
      check(!!get("[data-decoys]") === d.interactive, "who can change the decoys");
      const was = d.login_decoys;
      d.login_decoys = was.map((x) => ({ ...x, state: "on", why: "cut" }));
      for (const page of ["overview", "intrusions"]) {
        await visit(page);
        const shown = get("#page").innerText;
        check(!shown.includes(t("decoysUnused")) && !shown.includes(["没人用过", "Not used", "사용 안 됨", "未使用"][t.at]), "all is well on " + page + " while part of the log is missing");
      }
      d.login_decoys = was;
    }

    await visit("chat");
    if (!d.interactive) check(!get("#saybox") && !get("[data-hand]"), "read-only page offers controls");
    else if (d.setup?.ways.length) {
      // Nothing is asked of a server before the person says so, and only what the person changed is sent.
      const network = window.fetch;
      const sent = [];
      window.fetch = (path, request) => {
        if (request) sent.push([path, request.body]);
        return network(path, request);
      };
      const ask = $("ask");
      const button = (name) => ask.querySelector(name);
      const shows = async (name, where) => {
        await until(() => ask.open && button(name), where);
        drawn(where);
        check(ask.scrollWidth <= ask.clientWidth, "overflow in the dialog on " + where);
      };
      await visit("intrusions");
      get('[data-decoys=""]:not([data-act])').click();
      await shows("[data-copy]", "the command");
      check(ask.querySelectorAll(".pill.good").length === 1 && ask.querySelectorAll(".pill.soon").length === 1, "how far the command is");
      button('[data-act="back"]').click();
      await shows("[name=id]", "the servers");
      get('[name="login paris"]').value = "admin";
      check(!sent.length, "sent before the person said so: " + sent);
      button(".btn:not([type])").click();
      await shows("[data-copy]", "the next command");
      check(sent.length === 1 && sent[0][1] === JSON.stringify({ ids: ["tokyo", "paris"], off: false, ways: { paris: { login: "admin", key_file: "/home/me/.ssh/paris" } }, passphrase: "", lang: ui.lang }), "sent: " + sent);
      button('[data-act="close"]').click();
      get('[data-act="off"][data-decoys="paris"]').click();
      await shows("[name=id]", "one server to clean");
      button(".btn:not([type])").click();
      await until(() => sent.length === 2, "the removal");
      check(sent[1][1] === JSON.stringify({ ids: ["paris"], off: true, ways: {}, passphrase: "", lang: ui.lang }), "sent: " + sent[1]);
      await shows("[data-copy]", "the command that removes");
      button('[data-act="close"]').click();
      get('[data-act="test"][data-decoys="tokyo"]').click();
      await until(() => ask.querySelector(".stop.good"), "the test");
      check(sent[2].join() === '/api/v1/servers/decoys/test,{"id":"decoy-1"}', "sent: " + sent[2]);
      drawn("the test");
      button('[data-act="close"]').click();

      // Enter completes what is not written out, and then does it.
      get('[data-habit="type"]').click();
      const typed = get("#line input");
      const enter = (text) => {
        if (text !== undefined) {
          typed.value = text;
          typed.dispatchEvent(new Event("input", { bubbles: true }));
        }
        typed.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
      };
      sent.length = 0;
      enter("mode a");
      check(typed.value === "mode approve_only" && !sent.length, "half a command: " + typed.value + " " + sent);
      enter("mov");
      check(typed.value === "move" && !ask.open, "half a name: " + typed.value);
      enter();
      await shows("[name=name]", "the servers to move in with");
      check(ask.querySelectorAll("[name=name]:checked").length === 1 && ask.querySelectorAll("[name=name]:disabled").length === 1, "which servers can move");
      button(".btn:not([type])").click();
      await shows("[data-copy]", "the command for all");
      check(sent[1].join() === '/api/v1/servers/bring,' + JSON.stringify({ names: ["lyon"], lines: "", passphrase: "", lang: ui.lang }), "sent: " + sent[1]);
      button('[data-act="close"]').click();
      await open("protection");
      get('[data-move="tokyo"]').click();
      await shows("[name=way]", "what becomes of fail2ban");
      check(!ask.querySelector("[name=way]:checked") && button(".btn:not([type])").disabled, "KYUU has decided about fail2ban");
      check(ask.querySelectorAll("[name=never]:checked").length === 1 && ask.querySelectorAll("[name=never]:disabled").length === 1, "which addresses can move");
      button('[value="replace"]').click();
      button(".btn:not([type])").click();
      await until(() => sent.length === 3, "the decision");
      check(sent[2][1] === JSON.stringify({ ids: ["tokyo"], do: "replace", never: ["203.0.113.99"], passphrase: "", lang: ui.lang }), "sent: " + sent[2]);
      button('[data-act="close"]').click();
      get('[data-habit="click"]').click();
      window.fetch = network;
    } else {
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
      await until(() => !$("trouble").hidden, "refusal");
      check(get("#trouble p").textContent === t("chatBusy"), "refusal: " + $("trouble").textContent);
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
        check($("trouble").hidden, "the refusal is still shown after " + name);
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
      for (const page of ["overview", "alerts"]) {
        await visit(page);
        if (page === "overview") get("[data-audit]").click();
        await until(() => get("[data-audit]").ariaDisabled === "true" && get("[data-audit]").ariaLabel === t("auditing"), "an audit on " + page);
      }
      await visit("intrusions");
      get('[data-step="0"]').click();
      await until(() => get('[data-step="0"]').ariaPressed === "true", "step");
      await visit("protection");
      check(all("[data-mode]").length === 3, "blocking modes");
      const pending = d.actions.filter((a) => a.status === "pending");
      check(pending.length === 9, "pending actions " + pending.length);
      check(get('.nav [href="#protection"] .count')?.textContent === "9" && !get('.nav [href="#chat"] .count'), "the count is not next to the page with the actions");
      await open("protection/waiting");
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
        $("trouble").hidden = true;
        get('[data-verb="approve"]').click();
        await until(() => !$("trouble").hidden, "refused approval");
        check(get("#trouble p").textContent === t("xFailed"), "refused approval: " + $("trouble").textContent);
      }
      sound("pending actions");
    }
    root.dataset.review ||= "passed";
  } catch (error) {
    root.dataset.review = String(error);
  }
})();
`
