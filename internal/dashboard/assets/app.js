/* KYUU Web Console — Offline Interactive Client Controller */
(function () {
  "use strict";

  var ALLOWED_THEMES = ["auto", "light", "dark"];
  var ALLOWED_ACCENTS = ["rose", "blue", "purple", "green", "yellow", "monochrome"];
  var ALLOWED_STYLES = ["vivid", "tinted", "soft", "monochrome"];
  var SVG_NS = "http://www.w3.org/2000/svg";

  var state = {
    i18n: null,
    activeRoute: { kind: "overview", nav: "overview" },
    findingsCache: [],
    filterActiveOnly: true,
    searchQuery: "",

    topologyData: null,
    topologySig: "",
    topologyFilter: "all",
    topologySearch: "",
    topologySelectedID: "",
    topologyViewBox: null,
    topologyDefaultBox: null,

    defenseData: null,
    defenseToast: null,
    confirmStopOpen: false,

    streamSource: null,
    streamPaused: false,
    streamFilter: "all",
    streamEvents: [],
    streamRefreshTimer: null
  };

  function sanitizeChoice(val, allowed, fallback) {
    var clean = String(val || "").toLowerCase().trim();
    for (var i = 0; i < allowed.length; i += 1) {
      if (allowed[i] === clean) {
        return clean;
      }
    }
    return fallback;
  }

  function safeStorageGet(key) {
    try {
      return window.localStorage.getItem(key);
    } catch (_e) {
      return null;
    }
  }

  function safeStorageSet(key, val) {
    try {
      window.localStorage.setItem(key, val);
    } catch (_e) {
      return;
    }
  }

  function readAppearancePreference(key, attr) {
    return safeStorageGet(key) || document.documentElement.getAttribute(attr);
  }

  function applyAppearance(theme, accent, style) {
    var root = document.documentElement;
    var t = sanitizeChoice(theme, ALLOWED_THEMES, "auto");
    var a = sanitizeChoice(accent, ALLOWED_ACCENTS, "rose");
    var s = sanitizeChoice(style, ALLOWED_STYLES, "vivid");

    if (t === "auto") {
      root.removeAttribute("data-theme");
    } else {
      root.setAttribute("data-theme", t);
    }
    root.setAttribute("data-accent", a);
    root.setAttribute("data-accent-style", s);

    safeStorageSet("kyuu.theme", t);
    safeStorageSet("kyuu.accent", a);
    safeStorageSet("kyuu.accentStyle", s);

    syncOptionButtons("[data-set-theme]", "data-set-theme", t);
    syncOptionButtons("[data-set-accent]", "data-set-accent", a);
    syncOptionButtons("[data-set-style]", "data-set-style", s);
  }

  function syncOptionButtons(selector, attr, currentVal) {
    var nodes = document.querySelectorAll(selector);
    for (var i = 0; i < nodes.length; i += 1) {
      var isMatch = nodes[i].getAttribute(attr) === currentVal;
      nodes[i].setAttribute("aria-pressed", isMatch ? "true" : "false");
    }
  }

  function initAppearance() {
    applyAppearance(
      readAppearancePreference("kyuu.theme", "data-theme"),
      readAppearancePreference("kyuu.accent", "data-accent"),
      readAppearancePreference("kyuu.accentStyle", "data-accent-style")
    );
    var shell = document.querySelector(".app-shell");
    if (shell && safeStorageGet("kyuu.sidebar") === "collapsed") {
      shell.classList.add("is-sidebar-collapsed");
    }
  }

  function msg(key, fallback) {
    if (state.i18n && state.i18n[key]) {
      return state.i18n[key];
    }
    return fallback || key;
  }

  function loadI18n() {
    if (state.i18n) {
      return Promise.resolve(state.i18n);
    }
    return fetch("/api/v1/i18n/en", { credentials: "same-origin" })
      .then(function (res) {
        if (!res.ok) {
          throw new Error("i18n status " + res.status);
        }
        return res.json();
      })
      .then(function (payload) {
        state.i18n = (payload && payload.messages) || {};
        return state.i18n;
      });
  }

  function fetchJSON(url) {
    return fetch(url, {
      credentials: "same-origin",
      headers: { Accept: "application/json" }
    }).then(function (res) {
      if (!res.ok) {
        var err = new Error("HTTP " + res.status);
        err.status = res.status;
        throw err;
      }
      return res.json();
    });
  }

  function postJSON(url, body) {
    return fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        "X-Kyuu-Action": "1"
      },
      body: JSON.stringify(body || {})
    }).then(function (res) {
      return res.json().catch(function () {
        return {};
      }).then(function (payload) {
        if (!res.ok) {
          var err = new Error((payload && payload.error) || ("HTTP " + res.status));
          err.status = res.status;
          throw err;
        }
        return payload;
      });
    });
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (typeof text === "string") {
      node.textContent = text;
    }
    return node;
  }

  function svgEl(tag, attrs, text) {
    var node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      var keys = Object.keys(attrs);
      for (var i = 0; i < keys.length; i += 1) {
        node.setAttribute(keys[i], String(attrs[keys[i]]));
      }
    }
    if (typeof text === "string") {
      node.textContent = text;
    }
    return node;
  }

  function createIcon(kind) {
    var svg = svgEl("svg", { viewBox: "0 0 20 20", class: "icon-svg", "aria-hidden": "true" });
    if (kind === "high") {
      svg.appendChild(svgEl("circle", { cx: 10, cy: 10, r: 6.5 }));
      svg.appendChild(svgEl("circle", { cx: 10, cy: 10, r: 2 }));
    } else if (kind === "pass") {
      svg.appendChild(svgEl("path", { d: "M4.5 10.5L8.2 14.2L15.5 6.5" }));
    } else if (kind === "copy") {
      svg.appendChild(svgEl("rect", { x: 7, y: 7, width: 9, height: 9, rx: 2 }));
      svg.appendChild(svgEl("path", { d: "M13 7V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v6a2 2 0 0 0 2 2h2" }));
    } else if (kind === "chevron") {
      svg.setAttribute("class", "icon-svg ai-fold-chevron");
      svg.appendChild(svgEl("path", { d: "M7.5 5L12.5 10L7.5 15" }));
    } else if (kind === "back") {
      svg.appendChild(svgEl("path", { d: "M12.5 5L7.5 10L12.5 15" }));
    } else if (kind === "close") {
      svg.appendChild(svgEl("path", { d: "M5.5 5.5l9 9" }));
      svg.appendChild(svgEl("path", { d: "M14.5 5.5l-9 9" }));
    }
    return svg;
  }

  function truncateLabel(str, maxLen) {
    var s = String(str || "");
    if (s.length <= maxLen) return s;
    return s.slice(0, maxLen - 1) + "…";
  }

  function renderRiskBadge(f) {
    if (f.is_intrusion_card) {
      return el("span", "risk-intrusion-badge", f.severity_label);
    }
    if (f.is_critical_badge) {
      return el("span", "risk-critical-badge", f.severity_label);
    }
    if (f.has_warning_icon) {
      var highWrap = el("span", "risk-tag risk-high");
      highWrap.appendChild(createIcon("high"));
      highWrap.appendChild(document.createTextNode(f.severity_label));
      return highWrap;
    }
    if (f.has_pass_icon) {
      var passWrap = el("span", "risk-tag risk-pass");
      passWrap.appendChild(createIcon("pass"));
      passWrap.appendChild(document.createTextNode(f.severity_label));
      return passWrap;
    }
    return el("span", "risk-tag risk-medium", f.severity_label);
  }

  function renderLevelBadge(level) {
    var lv = String(level || "").toUpperCase();
    if (lv === "INTRUSION") return el("span", "risk-intrusion-badge", lv);
    if (lv === "CRITICAL") return el("span", "risk-critical-badge", lv);
    if (lv === "HIGH") return el("span", "risk-tag risk-high", lv);
    if (lv === "PASS") return el("span", "risk-tag risk-pass", lv);
    return el("span", "risk-tag risk-medium", lv || "INFO");
  }

  function renderIntrusionCard(alert) {
    var card = el("article", "card-intrusion");
    var incident = el("details", "incident");
    var hdr = el("summary", "intrusion-header");
    hdr.appendChild(el("span", "risk-intrusion-badge", alert.severity_label || "INTRUSION"));
    hdr.appendChild(el("span", "intrusion-title", alert.title || ""));
    hdr.appendChild(el("span", "incident-source mono", alert.source_ip || ""));
    hdr.appendChild(el("span", "incident-time tabular-nums", alert.time || ""));
    incident.appendChild(hdr);
    card.appendChild(incident);

    var grid = el("div", "intrusion-grid");
    var pairs = [
      [msg("intrusion.field.time", "Time"), alert.time, true],
      [msg("intrusion.field.decoy", "Decoy"), alert.decoy, true],
      [msg("intrusion.field.source_ip", "Source IP"), alert.source_ip, true],
      [msg("intrusion.field.asn", "ASN"), alert.asn, false],
      [msg("intrusion.field.credential", "Credential"), alert.credential, true]
    ];
    for (var i = 0; i < pairs.length; i += 1) {
      var cell = el("div", "");
      cell.appendChild(el("span", "intrusion-kv-label", pairs[i][0]));
      cell.appendChild(el("span", pairs[i][2] ? "intrusion-kv-value mono" : "intrusion-kv-value", pairs[i][1] || "Unknown"));
      grid.appendChild(cell);
    }
    incident.appendChild(grid);

    var payload = el("div", "intrusion-payload-box");
    payload.appendChild(el("div", "", msg("intrusion.field.user_agent", "User-Agent") + ": " + (alert.user_agent || "Unknown")));
    if (alert.request_summary) {
      payload.appendChild(el("div", "", msg("intrusion.field.request", "Request") + ": " + alert.request_summary));
    }
    incident.appendChild(payload);

    if (alert.ai_intel_lines && alert.ai_intel_lines.length > 0) {
      var details = document.createElement("details");
      details.className = "ai-fold";
      var summary = document.createElement("summary");
      summary.className = "ai-fold-summary";
      summary.appendChild(createIcon("chevron"));
      summary.appendChild(el("span", "ai-badge", msg("badge.ai", "AI")));
      details.appendChild(summary);
      details.appendChild(el("p", "ai-plain-text", alert.ai_intel_lines.join(" ")));
      incident.appendChild(details);
    } else if (alert.intel_brief_lines && alert.intel_brief_lines.length > 0) {
      incident.appendChild(el("p", "ai-plain-text", alert.intel_brief_lines.join(" ")));
    }

    if (alert.actions && alert.actions.length > 0) {
      var actionsRow = el("div", "intrusion-actions");
      for (var a = 0; a < alert.actions.length; a += 1) {
        if (a > 0) {
          actionsRow.appendChild(el("span", "intrusion-action-dot", "·"));
        }
        actionsRow.appendChild(el("span", "", alert.actions[a]));
      }
      incident.appendChild(actionsRow);
    }
    return card;
  }

  function renderFindingCard(f, showFullDetail) {
    var cardClass = f.is_intrusion_card ? "card-intrusion finding-card" : "surface-card finding-card";
    var card = el("article", cardClass);

    var hdr = el("div", "finding-card-header");
    var headline = el("div", "finding-card-headline");
    headline.appendChild(renderRiskBadge(f));

    var h3 = el("h3", "finding-card-title");
    if (showFullDetail) {
      h3.textContent = f.title;
    } else {
      var link = el("a", "", f.title);
      link.setAttribute("href", f.detail_path || ("/findings/" + f.short_id));
      link.setAttribute("data-nav-finding", f.short_id);
      h3.appendChild(link);
    }
    headline.appendChild(h3);
    hdr.appendChild(headline);
    hdr.appendChild(el("span", "status-tag", f.status_label || f.status));
    card.appendChild(hdr);

    card.appendChild(el("p", "finding-card-sub mono", f.meta_line));
    if (f.history_line) {
      card.appendChild(el("p", "finding-history-line tabular-nums", f.history_line));
    }

    /* Deterministic RemediationPlan.Commands ONLY */
    if (f.has_remediation) {
      var rem = el("div", "surface-block remediation-block");
      var remHdr = el("div", "remediation-header");
      remHdr.appendChild(el("span", "remediation-title mono", f.fix_header || msg("finding.fix", "Fix")));

      if (f.commands && f.commands.length > 0) {
        var copyLabel = msg("dashboard.action.copy_commands", "Copy commands");
        var copyBtn = document.createElement("button");
        copyBtn.type = "button";
        copyBtn.className = "icon-btn copy-cmd-btn";
        copyBtn.setAttribute("title", copyLabel);
        copyBtn.setAttribute("aria-label", copyLabel);
        copyBtn.setAttribute("data-commands", f.commands.join("\n"));
        copyBtn.appendChild(createIcon("copy"));
        remHdr.appendChild(copyBtn);
      }
      rem.appendChild(remHdr);

      if (f.commands && f.commands.length > 0) {
        var pre = el("pre", "remediation-commands mono");
        pre.appendChild(el("code", "", f.commands.join("\n")));
        rem.appendChild(pre);
      } else if (f.remediation_notes) {
        rem.appendChild(el("p", "remediation-notes", f.remediation_notes));
      }
      card.appendChild(rem);
    }

    /* AIExplanation folded by default, AI badge only, plain text, ZERO copy button */
    if (f.ai_explanation) {
      var details = document.createElement("details");
      details.className = "ai-fold";
      var summary = document.createElement("summary");
      summary.className = "ai-fold-summary";
      summary.appendChild(createIcon("chevron"));
      summary.appendChild(el("span", "ai-badge", msg("badge.ai", "AI")));
      details.appendChild(summary);
      details.appendChild(el("p", "ai-plain-text", f.ai_explanation));
      card.appendChild(details);
    } else if (f.template_explanation) {
      card.appendChild(el("p", "ai-plain-text", f.template_explanation));
    }

    if (showFullDetail) {
      if (f.vuln) {
        var vGrid = el("div", "detail-kv-grid");
        var vItems = [
          [msg("dashboard.field.cve", "CVE"), f.vuln.cve || f.vuln.id, true],
          [msg("dashboard.field.package", "Package"), f.vuln.package, true],
          [msg("dashboard.field.kev", "KEV"), f.vuln.kev ? msg("dashboard.value.yes", "Yes") : msg("dashboard.value.no", "No"), false],
          [msg("dashboard.field.epss", "EPSS"), f.vuln.epss, true],
          [msg("dashboard.field.cvss", "CVSS"), f.vuln.cvss, true]
        ];
        for (var vi = 0; vi < vItems.length; vi += 1) {
          if (vItems[vi][1]) {
            var vBox = el("div", "detail-kv-item");
            vBox.appendChild(el("span", "detail-kv-key", vItems[vi][0]));
            vBox.appendChild(el("span", vItems[vi][2] ? "detail-kv-val mono" : "detail-kv-val", vItems[vi][1]));
            vGrid.appendChild(vBox);
          }
        }
        card.appendChild(vGrid);
      }

      if (f.evidence_entries && f.evidence_entries.length > 0) {
        card.appendChild(el("h4", "section-heading", msg("dashboard.section.evidence", "Structured evidence")));
        var evGrid = el("div", "detail-kv-grid");
        for (var ei = 0; ei < f.evidence_entries.length; ei += 1) {
          var entry = f.evidence_entries[ei];
          var evBox = el("div", "detail-kv-item");
          evBox.appendChild(el("span", "detail-kv-key mono", entry.key));
          evBox.appendChild(el("span", entry.is_mono ? "detail-kv-val mono" : "detail-kv-val", entry.value));
          evGrid.appendChild(evBox);
        }
        card.appendChild(evGrid);
      }

      if (f.attack_path && f.attack_path.length > 0) {
        card.appendChild(el("h4", "section-heading", msg("dashboard.section.attack_path", "Attack path")));
        var apBlock = el("div", "surface-block");
        for (var ai = 0; ai < f.attack_path.length; ai += 1) {
          apBlock.appendChild(el("p", "remediation-notes", (ai + 1) + ". " + f.attack_path[ai]));
        }
        card.appendChild(apBlock);
      }
    }

    var footer = el("div", "finding-card-footer");
    footer.appendChild(el("span", "mono tabular-nums", f.footer_line));
    if (f.ticket_url) {
      var issueLink = el("a", "mono", msg("dashboard.action.open_issue", "Open issue"));
      issueLink.setAttribute("href", f.ticket_url);
      issueLink.setAttribute("rel", "noopener noreferrer");
      footer.appendChild(issueLink);
    } else if (showFullDetail && f.cli_command) {
      footer.appendChild(el("span", "mono", f.cli_command));
    }
    card.appendChild(footer);

    return card;
  }

  function setLoading(loading) {
    var loader = document.getElementById("page-loader");
    var content = document.getElementById("view-content");
    if (loader) {
      loader.hidden = !loading;
    }
    if (content) {
      content.hidden = loading;
    }
  }

  function setActiveNav(viewName) {
    var tabs = document.querySelectorAll(".nav-tab[data-view]");
    for (var i = 0; i < tabs.length; i += 1) {
      var active = tabs[i].getAttribute("data-view") === viewName;
      if (active) {
        tabs[i].classList.add("is-active");
        tabs[i].setAttribute("aria-current", "page");
      } else {
        tabs[i].classList.remove("is-active");
        tabs[i].removeAttribute("aria-current");
      }
    }
  }

  function showOperationalError(container, text) {
    container.textContent = "";
    var banner = el("div", "operational-notice");
    banner.setAttribute("role", "status");
    banner.appendChild(createIcon("high"));
    banner.appendChild(el("span", "", text));
    container.appendChild(banner);
  }

  /* ── Overview View ─────────────────────────────────────────────────────── */
  function renderOverviewView(container, data) {
    container.textContent = "";

    if (data.active_intrusions && data.active_intrusions.length > 0) {
      for (var k = 0; k < data.active_intrusions.length; k += 1) {
        container.appendChild(renderIntrusionCard(data.active_intrusions[k]));
      }
    }

    var pageHdr = el("div", "page-header");
    pageHdr.appendChild(el("h1", "page-title", msg("dashboard.page.overview", "Audit overview")));
    var date = el("time", "page-meta tabular-nums", data.generated_date + " UTC");
    date.dateTime = data.generated_date;
    pageHdr.appendChild(date);
    container.appendChild(pageHdr);

    var metrics = el("div", "metrics-grid");
    var mList = [
      [msg("dashboard.metric.active_findings", "Active findings"), String(data.active_findings || 0)],
      [msg("dashboard.metric.hosts_scanned", "Monitored hosts"), String(data.hosts_scanned || 0)],
      [msg("dashboard.metric.active_traps", "Active decoys"), String(data.active_traps || 0)],
      [msg("dashboard.metric.recon_24h", "External hits · 24 h"), String(data.recon_hits_24h || 0)]
    ];
    for (var m = 0; m < mList.length; m += 1) {
      var mCard = el("div", "surface-card-md");
      mCard.appendChild(el("span", "metric-label", mList[m][0]));
      mCard.appendChild(el("span", "metric-value tabular-nums", mList[m][1]));
      metrics.appendChild(mCard);
    }
    container.appendChild(metrics);

    var columns = el("div", "report-columns");
    var priorities = el("section", "priorities");
    var topHdr = el("div", "section-head");
    topHdr.appendChild(el("h2", "section-heading", msg("dashboard.section.top_findings", "Priority findings")));
    var allBtn = el("a", "btn btn-primary", msg("dashboard.action.view_findings", "View all findings"));
    allBtn.href = "/?view=findings";
    allBtn.setAttribute("data-view-link", "findings");
    topHdr.appendChild(allBtn);
    priorities.appendChild(topHdr);
    columns.appendChild(priorities);
    container.appendChild(columns);

    var push = data.push_findings || [];
    if (!push.length) {
      priorities.appendChild(el("div", "empty-state", msg("audit.no_findings", "No active findings")));
    } else {
      var group = el("div", "list-group");
      push.forEach(function (pf) {
        var row = el("a", "finding-row");
        row.setAttribute("href", pf.detail_path || ("/findings/" + pf.short_id));
        row.setAttribute("data-nav-finding", pf.short_id);
        var meta = el("div", "finding-row-meta");
        meta.appendChild(renderRiskBadge(pf));
        meta.appendChild(el("span", "mono", pf.asset_label));
        meta.appendChild(el("span", "mono tabular-nums", pf.short_id));
        row.appendChild(meta);
        row.appendChild(el("span", "finding-row-title", pf.title));
        group.appendChild(row);
      });
      if (data.remaining_label) {
        var more = el("a", "more-findings", data.remaining_label + " " + msg("dashboard.action.more_findings", "more to review"));
        more.href = "/?view=findings";
        more.setAttribute("data-view-link", "findings");
        group.appendChild(more);
      }
      priorities.appendChild(group);
    }

    var zt = data.zero_trust;
    if (!zt) return;
    var panel = el("section", "score-panel");
    var heading = el("div", "section-head");
    heading.appendChild(el("h2", "section-heading", msg("dashboard.section.zero_trust", "Zero trust laws")));
    panel.appendChild(heading);
    var line = el("div", "score-line tabular-nums");
    var number = el("strong", "zt-score-number", zt.has_score ? String(zt.score) : "—");
    number.appendChild(el("small", "", "/100"));
    line.appendChild(number);
    line.appendChild(el("span", "", zt.assessed_count + "/" + zt.total_laws + " " + msg("dashboard.assessed", "assessed")));
    panel.appendChild(line);
    var laws = el("div", "zt-laws-list");
    (zt.laws || []).forEach(function (law) {
      var kind = sanitizeChoice(law.segment_kind, ["pass", "warning"], "na");
      var item = el("div", "zt-law-item");
      var label = el("div", "zt-label");
      label.appendChild(el("span", "zt-law-id mono", law.id));
      label.appendChild(el("span", "zt-law-title", law.name));
      label.appendChild(el("span", "zt-law-status zt-status-" + kind, law.status_label));
      item.appendChild(label);
      if (kind !== "na" && typeof law.score === "number") {
        var measure = el("div", "law-measure");
        var bar = el("meter");
        bar.min = 0;
        bar.max = 100;
        bar.value = law.score;
        bar.setAttribute("aria-label", law.name);
        measure.appendChild(bar);
        measure.appendChild(el("span", "tabular-nums", String(law.score)));
        item.appendChild(measure);
      } else {
        var na = el("div", "zt-segment-na");
        na.setAttribute("aria-hidden", "true");
        item.appendChild(na);
      }
      laws.appendChild(item);
    });
    panel.appendChild(laws);
    columns.appendChild(panel);
  }

  /* ── Interactive SVG Asset Topology View (ARTEX-inspired, 100% offline) ── */
  function topologySignature(data) {
    if (!data || !data.graph) return "";
    var ns = data.graph.nodes || [];
    var es = data.graph.edges || [];
    return JSON.stringify([
      ns.map(function (n) { return [n.id, n.kind, n.risk, n.finding_count, n.active_actions, n.pending_actions]; }),
      es.map(function (e) { return [e.id, e.from, e.to, e.kind]; })
    ]);
  }

  function nodeMatchesFilter(n) {
    var f = state.topologyFilter;
    if (f === "risky") {
      var r = String(n.risk || "").toUpperCase();
      if (r !== "INTRUSION" && r !== "CRITICAL" && r !== "HIGH") return false;
    } else if (f === "public") {
      if (String(n.exposure || "").toLowerCase().indexOf("public") !== 0 && n.kind !== "edge_cdn" && n.kind !== "domain") return false;
    } else if (f === "hosts") {
      if (n.kind !== "host" && n.kind !== "ad_domain") return false;
    } else if (f === "services") {
      if (n.kind !== "port_service" && n.kind !== "proxy_route" && n.kind !== "ai_service" && n.kind !== "container") return false;
    } else if (f === "threats") {
      if (n.kind !== "attacker_ip" && String(n.risk || "").toUpperCase() !== "INTRUSION") return false;
    } else if (f === "decoys") {
      if (n.kind !== "canary_trap") return false;
    }
    var q = state.topologySearch.toLowerCase().trim();
    if (!q) return true;
    var hay = [n.label, n.sublabel, n.kind, n.host, n.target_id, n.address, n.exposure, n.risk].join(" ").toLowerCase();
    return hay.indexOf(q) !== -1;
  }

  function nodeBarClass(n) {
    var r = String(n.risk || "").toUpperCase();
    if (r === "INTRUSION") return "topo-node-bar-error";
    if (r === "CRITICAL" || r === "HIGH") return "topo-node-bar-warning";
    if (r === "PASS" || n.active_actions > 0) return "topo-node-bar-pass";
    if (n.kind === "ai_service" || n.kind === "edge_cdn" || n.kind === "canary_trap") return "topo-node-bar-accent";
    return "topo-node-bar-neutral";
  }

  function applySVGViewBox(svg, vb) {
    if (!svg || !vb) return;
    svg.setAttribute("viewBox", [
      Math.round(vb.x),
      Math.round(vb.y),
      Math.max(240, Math.round(vb.w)),
      Math.max(180, Math.round(vb.h))
    ].join(" "));
  }

  function renderTopologyInspector(layoutWrap, data) {
    var existing = layoutWrap.querySelector(".topology-inspector");
    if (existing) {
      layoutWrap.removeChild(existing);
    }
    var nodes = (data && data.graph && data.graph.nodes) || [];
    var edges = (data && data.graph && data.graph.edges) || [];
    var selected = null;
    for (var i = 0; i < nodes.length; i += 1) {
      if (nodes[i].id === state.topologySelectedID) {
        selected = nodes[i];
        break;
      }
    }
    if (!selected) {
      layoutWrap.classList.remove("has-inspector");
      return;
    }
    layoutWrap.classList.add("has-inspector");

    var panel = el("aside", "topology-inspector");
    var hdr = el("div", "section-head");
    hdr.appendChild(el("h2", "section-heading", msg("dashboard.section.inspector", "Node inspector")));
    var closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "icon-btn";
    closeBtn.setAttribute("title", msg("dashboard.action.close", "Close"));
    closeBtn.setAttribute("aria-label", msg("dashboard.action.close", "Close"));
    closeBtn.appendChild(createIcon("close"));
    closeBtn.addEventListener("click", function () {
      state.topologySelectedID = "";
      renderTopologyView(document.getElementById("view-content"), state.topologyData);
    });
    hdr.appendChild(closeBtn);
    panel.appendChild(hdr);

    var headBlock = el("div", "");
    headBlock.appendChild(renderLevelBadge(selected.risk));
    var titleEl = el("h3", "finding-card-title", selected.label || selected.id);
    headBlock.appendChild(titleEl);
    if (selected.sublabel) {
      headBlock.appendChild(el("p", "finding-card-sub mono", selected.sublabel));
    }
    panel.appendChild(headBlock);

    var kv = el("div", "detail-kv-grid");
    var fields = [
      ["Kind", selected.kind, true],
      ["Exposure", selected.exposure || "internal", false],
      ["Host", selected.host || selected.target_id, true],
      ["Address", selected.address, true],
      ["Port", selected.port ? String(selected.port) + (selected.proto ? "/" + selected.proto : "") : "", true]
    ];
    for (var fi = 0; fi < fields.length; fi += 1) {
      if (!fields[fi][1]) continue;
      var item = el("div", "detail-kv-item");
      item.appendChild(el("span", "detail-kv-key", fields[fi][0]));
      item.appendChild(el("span", fields[fi][2] ? "detail-kv-val mono" : "detail-kv-val", fields[fi][1]));
      kv.appendChild(item);
    }
    panel.appendChild(kv);

    if (selected.zero_trust_laws && selected.zero_trust_laws.length > 0) {
      var ztSec = el("div", "inspector-section");
      ztSec.appendChild(el("span", "detail-kv-key", msg("dashboard.section.zero_trust", "Zero trust laws")));
      var ztRow = el("div", "chip-row");
      for (var zi = 0; zi < selected.zero_trust_laws.length; zi += 1) {
        ztRow.appendChild(el("span", "status-tag mono", selected.zero_trust_laws[zi]));
      }
      ztSec.appendChild(ztRow);
      panel.appendChild(ztSec);
    }

    /* Linked findings -> deep-link directly to /findings/{id} */
    if (selected.finding_ids && selected.finding_ids.length > 0) {
      var fSec = el("div", "inspector-section");
      fSec.appendChild(el("span", "detail-kv-key", msg("dashboard.page.findings", "Findings") + " (" + selected.finding_ids.length + ")"));
      for (var fn = 0; fn < selected.finding_ids.length; fn += 1) {
        var fid = selected.finding_ids[fn];
        var shortFid = fid.length > 8 ? fid.slice(0, 8) : fid;
        var flink = el("a", "inspector-link-row mono");
        flink.setAttribute("href", "/findings/" + encodeURIComponent(shortFid));
        flink.setAttribute("data-nav-finding", shortFid);
        flink.appendChild(el("span", "", shortFid));
        flink.appendChild(el("span", "", "Open"));
        fSec.appendChild(flink);
      }
      panel.appendChild(fSec);
    }

    /* Connected neighbors */
    var nodeMap = {};
    for (var nm = 0; nm < nodes.length; nm += 1) {
      nodeMap[nodes[nm].id] = nodes[nm];
    }
    var rels = [];
    for (var ei = 0; ei < edges.length; ei += 1) {
      if (edges[ei].from === selected.id && nodeMap[edges[ei].to]) {
        rels.push({ dir: "->", kind: edges[ei].kind, target: nodeMap[edges[ei].to] });
      } else if (edges[ei].to === selected.id && nodeMap[edges[ei].from]) {
        rels.push({ dir: "<-", kind: edges[ei].kind, target: nodeMap[edges[ei].from] });
      }
    }
    if (rels.length > 0) {
      var eSec = el("div", "inspector-section");
      eSec.appendChild(el("span", "detail-kv-key", msg("dashboard.metric.graph_edges", "Connections") + " (" + rels.length + ")"));
      var maxRel = Math.min(rels.length, 10);
      for (var ri = 0; ri < maxRel; ri += 1) {
        (function (rel) {
          var btn = el("button", "inspector-link-row");
          btn.type = "button";
          btn.appendChild(el("span", "mono", rel.dir + " " + rel.kind));
          btn.appendChild(el("span", "", truncateLabel(rel.target.label, 22)));
          btn.addEventListener("click", function () {
            state.topologySelectedID = rel.target.id;
            renderTopologyView(document.getElementById("view-content"), state.topologyData);
          });
          eSec.appendChild(btn);
        })(rels[ri]);
      }
      panel.appendChild(eSec);
    }

    /* Interactive quick actions when enabled */
    if (data.interactive && (selected.target_id || selected.host)) {
      var qSec = el("div", "inspector-section");
      var targetVal = selected.target_id || selected.host;
      var defBtn = el("button", "btn btn-primary btn-sm", msg("dashboard.action.run_defend", "Run defend") + " (dry-run)");
      defBtn.type = "button";
      defBtn.addEventListener("click", function () {
        defBtn.disabled = true;
        postJSON("/api/v1/missions/defend", { target: targetVal, mode: "posture", dry_run: true })
          .then(function () {
            state.defenseToast = { kind: "pass", text: "Dry-run defend mission queued for " + targetVal };
            navigateTo("/?view=defense", true);
          })
          .catch(function (err) {
            defBtn.disabled = false;
            state.defenseToast = { kind: "warning", text: err.message || "Mission request failed" };
          });
      });
      qSec.appendChild(defBtn);
      panel.appendChild(qSec);
    }

    layoutWrap.appendChild(panel);
  }

  function renderTopologySVG(canvasWrap, data) {
    canvasWrap.textContent = "";
    var graph = (data && data.graph) || { nodes: [], edges: [] };
    var allNodes = graph.nodes || [];
    var allEdges = graph.edges || [];
    var layers = (data && data.layers) || [];

    var matched = {};
    var matchedCount = 0;
    for (var i = 0; i < allNodes.length; i += 1) {
      if (nodeMatchesFilter(allNodes[i])) {
        matched[allNodes[i].id] = true;
        matchedCount += 1;
      }
    }

    if (allNodes.length === 0) {
      canvasWrap.appendChild(el("div", "empty-state", msg("dashboard.topology.empty", "No topology assets collected yet")));
      return;
    }

    /* Group nodes by deterministic topology.Layer (0..5) */
    var byLayer = {};
    var activeLayers = [];
    for (var li = 0; li < allNodes.length; li += 1) {
      var lyr = allNodes[li].layer;
      if (!byLayer[lyr]) {
        byLayer[lyr] = [];
        activeLayers.push(lyr);
      }
      byLayer[lyr].push(allNodes[li]);
    }
    activeLayers.sort(function (a, b) { return a - b; });

    var layerTitleMap = {};
    for (var lt = 0; lt < layers.length; lt += 1) {
      layerTitleMap[layers[lt].layer] = layers[lt].title;
    }

    var colW = 204;
    var colGap = 44;
    var padX = 24;
    var padY = 52;
    var nodeW = 176;
    var nodeH = 56;
    var rowGap = 16;

    var maxRows = 1;
    for (var al = 0; al < activeLayers.length; al += 1) {
      var cnt = byLayer[activeLayers[al]].length;
      if (cnt > maxRows) maxRows = cnt;
    }
    var worldW = Math.max(960, padX * 2 + activeLayers.length * colW + Math.max(0, activeLayers.length - 1) * colGap);
    var worldH = Math.max(460, padY + 32 + maxRows * (nodeH + rowGap));

    state.topologyDefaultBox = { x: 0, y: 0, w: worldW, h: worldH };
    if (!state.topologyViewBox) {
      state.topologyViewBox = { x: 0, y: 0, w: worldW, h: worldH };
    }

    var svg = svgEl("svg", {
      class: "topology-svg",
      role: "img",
      "aria-label": msg("dashboard.section.topology_graph", "Interactive asset graph")
    });
    applySVGViewBox(svg, state.topologyViewBox);

    /* Compute positions and render column backdrops */
    var pos = {};
    var colsGroup = svgEl("g", {});
    for (var ci = 0; ci < activeLayers.length; ci += 1) {
      var layerNum = activeLayers[ci];
      var colX = padX + ci * (colW + colGap);
      var colNodes = byLayer[layerNum];
      colsGroup.appendChild(svgEl("rect", {
        x: colX - 10,
        y: 14,
        width: colW - 8,
        height: worldH - 28,
        rx: 14,
        class: "topo-col-bg"
      }));
      var titleStr = (layerTitleMap[layerNum] || ("Layer " + layerNum)) + " (" + colNodes.length + ")";
      colsGroup.appendChild(svgEl("text", {
        x: colX + 4,
        y: 36,
        class: "topo-col-title"
      }, titleStr));

      for (var r = 0; r < colNodes.length; r += 1) {
        var nx = colX + 4;
        var ny = padY + r * (nodeH + rowGap);
        pos[colNodes[r].id] = { x: nx, y: ny, cx: nx + nodeW / 2, cy: ny + nodeH / 2 };
      }
    }
    svg.appendChild(colsGroup);

    /* Compute selected neighborhood for highlight */
    var neighborSet = {};
    if (state.topologySelectedID) {
      neighborSet[state.topologySelectedID] = true;
      for (var ne = 0; ne < allEdges.length; ne += 1) {
        if (allEdges[ne].from === state.topologySelectedID) neighborSet[allEdges[ne].to] = true;
        if (allEdges[ne].to === state.topologySelectedID) neighborSet[allEdges[ne].from] = true;
      }
    }

    /* Render curved vector edges */
    var edgeGroup = svgEl("g", {});
    for (var ei = 0; ei < allEdges.length; ei += 1) {
      var e = allEdges[ei];
      var p1 = pos[e.from];
      var p2 = pos[e.to];
      if (!p1 || !p2) continue;

      var sx = p1.x + nodeW;
      var sy = p1.cy;
      var tx = p2.x;
      var ty = p2.cy;
      var d;
      if (Math.abs(p1.x - p2.x) < 10) {
        // Same-column lateral path curves softly along right edge
        var arcX = p1.x + nodeW + 30;
        d = "M " + sx + " " + sy + " C " + arcX + " " + sy + ", " + arcX + " " + ty + ", " + sx + " " + ty;
      } else {
        if (p1.x > p2.x) {
          sx = p1.x;
          tx = p2.x + nodeW;
        }
        var midX = (sx + tx) / 2;
        d = "M " + sx + " " + sy + " C " + midX + " " + sy + ", " + midX + " " + ty + ", " + tx + " " + ty;
      }
      var eCls = "topo-edge topo-edge-" + sanitizeChoice(e.kind, [
        "fronts", "routes_to", "exposes", "hosts", "east_west_reachable", "attacks", "mitigated_by"
      ], "exposes");
      if (state.topologySelectedID) {
        if (e.from === state.topologySelectedID || e.to === state.topologySelectedID) {
          eCls += " is-highlighted";
        } else {
          eCls += " is-dimmed";
        }
      } else if (matchedCount < allNodes.length && (!matched[e.from] || !matched[e.to])) {
        eCls += " is-dimmed";
      }
      var pathEl = svgEl("path", { d: d, class: eCls });
      pathEl.appendChild(svgEl("title", {}, e.kind + (e.label ? " · " + e.label : "")));
      edgeGroup.appendChild(pathEl);
    }
    svg.appendChild(edgeGroup);

    /* Render interactive node cards */
    var nodeGroup = svgEl("g", {});
    for (var ni = 0; ni < allNodes.length; ni += 1) {
      (function (n) {
        var p = pos[n.id];
        if (!p) return;
        var nCls = "topo-node";
        if (n.id === state.topologySelectedID) {
          nCls += " is-selected";
        }
        if (state.topologySelectedID && !neighborSet[n.id]) {
          nCls += " is-dimmed";
        } else if (!state.topologySelectedID && matchedCount < allNodes.length && !matched[n.id]) {
          nCls += " is-dimmed";
        }
        var g = svgEl("g", { class: nCls, tabindex: "0", role: "button", "aria-label": n.label + " (" + n.kind + ")" });
        g.appendChild(svgEl("rect", {
          x: p.x,
          y: p.y,
          width: nodeW,
          height: nodeH,
          rx: 12,
          class: "topo-node-box"
        }));
        g.appendChild(svgEl("rect", {
          x: p.x + 1,
          y: p.y + 8,
          width: 4,
          height: nodeH - 16,
          rx: 2,
          class: nodeBarClass(n)
        }));
        g.appendChild(svgEl("text", {
          x: p.x + 14,
          y: p.y + 23,
          class: "topo-node-title"
        }, truncateLabel(n.label || n.id, 20)));
        var subLine = n.sublabel || n.kind;
        g.appendChild(svgEl("text", {
          x: p.x + 14,
          y: p.y + 41,
          class: "topo-node-sub"
        }, truncateLabel(subLine, 22)));

        if (n.finding_count > 0 || n.active_actions > 0) {
          var badgeTxt = n.finding_count > 0 ? (n.finding_count + "F") : (n.active_actions + "R");
          g.appendChild(svgEl("text", {
            x: p.x + nodeW - 10,
            y: p.y + 21,
            "text-anchor": "end",
            class: "topo-node-badge"
          }, badgeTxt));
        }

        g.addEventListener("click", function (ev) {
          ev.stopPropagation();
          state.topologySelectedID = (state.topologySelectedID === n.id) ? "" : n.id;
          renderTopologyView(document.getElementById("view-content"), state.topologyData);
        });
        g.addEventListener("keydown", function (ev) {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            state.topologySelectedID = (state.topologySelectedID === n.id) ? "" : n.id;
            renderTopologyView(document.getElementById("view-content"), state.topologyData);
          }
        });
        nodeGroup.appendChild(g);
      })(allNodes[ni]);
    }
    svg.appendChild(nodeGroup);

    /* Pointer drag panning via viewBox coordinates (zero CSS scale) */
    var drag = null;
    svg.addEventListener("pointerdown", function (ev) {
      if (ev.target && ev.target.closest && ev.target.closest(".topo-node")) return;
      drag = {
        x: ev.clientX,
        y: ev.clientY,
        vbX: state.topologyViewBox.x,
        vbY: state.topologyViewBox.y
      };
      svg.classList.add("is-panning");
    });
    svg.addEventListener("pointermove", function (ev) {
      if (!drag) return;
      var rect = svg.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      var dx = (ev.clientX - drag.x) * (state.topologyViewBox.w / rect.width);
      var dy = (ev.clientY - drag.y) * (state.topologyViewBox.h / rect.height);
      state.topologyViewBox.x = drag.vbX - dx;
      state.topologyViewBox.y = drag.vbY - dy;
      applySVGViewBox(svg, state.topologyViewBox);
    });
    var endPan = function () {
      drag = null;
      svg.classList.remove("is-panning");
    };
    svg.addEventListener("pointerup", endPan);
    svg.addEventListener("pointerleave", endPan);

    canvasWrap.appendChild(svg);
  }

  function zoomTopology(factor) {
    if (!state.topologyViewBox || !state.topologyDefaultBox) return;
    var vb = state.topologyViewBox;
    var nextW = Math.max(360, Math.min(state.topologyDefaultBox.w * 1.8, vb.w * factor));
    var nextH = Math.max(240, Math.min(state.topologyDefaultBox.h * 1.8, vb.h * factor));
    vb.x += (vb.w - nextW) / 2;
    vb.y += (vb.h - nextH) / 2;
    vb.w = nextW;
    vb.h = nextH;
    var svg = document.querySelector(".topology-svg");
    applySVGViewBox(svg, vb);
  }

  function renderTopologyView(container, data) {
    if (!container) return;
    state.topologyData = data;
    state.topologySig = topologySignature(data);
    container.textContent = "";

    var stats = (data && data.graph && data.graph.stats) || {};
    var hdr = el("div", "page-header");
    hdr.appendChild(el("h1", "page-title", msg("dashboard.page.topology", "Asset topology")));
    hdr.appendChild(el("span", "page-meta tabular-nums", String(stats.node_count || 0) + " · " + String(stats.edge_count || 0)));
    container.appendChild(hdr);

    var metrics = el("div", "metrics-grid");
    var mList = [
      [msg("dashboard.metric.graph_nodes", "Assets"), String(stats.node_count || 0)],
      [msg("dashboard.metric.graph_edges", "Connections"), String(stats.edge_count || 0)],
      [msg("dashboard.metric.public_exposed", "Public exposed"), String(stats.public_endpoints || 0)],
      [msg("dashboard.metric.lateral_paths", "Lateral paths"), String(stats.lateral_paths || 0)]
    ];
    for (var m = 0; m < mList.length; m += 1) {
      var mCard = el("div", "surface-card-md");
      mCard.appendChild(el("span", "metric-label", mList[m][0]));
      mCard.appendChild(el("span", "metric-value tabular-nums", mList[m][1]));
      metrics.appendChild(mCard);
    }
    container.appendChild(metrics);

    var layout = el("div", "topology-layout");
    layout.id = "topology-root";
    var stage = el("section", "topology-stage");

    var toolbar = el("div", "topology-toolbar");
    var search = document.createElement("input");
    search.type = "search";
    search.id = "topology-search";
    search.className = "search-input";
    search.placeholder = msg("dashboard.topology.search", "Filter assets by host, domain, IP, port, or service");
    search.setAttribute("aria-label", search.placeholder);
    search.value = state.topologySearch;
    toolbar.appendChild(search);

    var zoomBtns = el("div", "chip-row");
    var zOut = el("button", "btn btn-sm", "−");
    zOut.type = "button";
    zOut.setAttribute("title", msg("dashboard.action.zoom_out", "Zoom out"));
    zOut.setAttribute("aria-label", msg("dashboard.action.zoom_out", "Zoom out"));
    zOut.addEventListener("click", function () { zoomTopology(1.25); });

    var zIn = el("button", "btn btn-sm", "+");
    zIn.type = "button";
    zIn.setAttribute("title", msg("dashboard.action.zoom_in", "Zoom in"));
    zIn.setAttribute("aria-label", msg("dashboard.action.zoom_in", "Zoom in"));
    zIn.addEventListener("click", function () { zoomTopology(0.8); });

    var zFit = el("button", "btn btn-sm", msg("dashboard.action.zoom_fit", "Reset view"));
    zFit.type = "button";
    zFit.addEventListener("click", function () {
      if (state.topologyDefaultBox) {
        state.topologyViewBox = {
          x: state.topologyDefaultBox.x,
          y: state.topologyDefaultBox.y,
          w: state.topologyDefaultBox.w,
          h: state.topologyDefaultBox.h
        };
        applySVGViewBox(document.querySelector(".topology-svg"), state.topologyViewBox);
      }
    });
    zoomBtns.appendChild(zOut);
    zoomBtns.appendChild(zIn);
    zoomBtns.appendChild(zFit);
    toolbar.appendChild(zoomBtns);
    stage.appendChild(toolbar);

    var pills = el("div", "filter-pills");
    var filters = [
      ["all", "All"],
      ["risky", "At risk"],
      ["public", "Public"],
      ["hosts", "Hosts"],
      ["services", "Services & AI"],
      ["threats", "Threats"],
      ["decoys", "Decoys"]
    ];
    for (var fi = 0; fi < filters.length; fi += 1) {
      (function (fKey, fLabel) {
        var pill = el("button", state.topologyFilter === fKey ? "filter-pill is-selected" : "filter-pill", fLabel);
        pill.type = "button";
        pill.addEventListener("click", function () {
          state.topologyFilter = fKey;
          renderTopologyView(container, state.topologyData);
        });
        pills.appendChild(pill);
      })(filters[fi][0], filters[fi][1]);
    }
    stage.appendChild(pills);

    var canvasWrap = el("div", "topology-canvas-wrap");
    renderTopologySVG(canvasWrap, data);
    stage.appendChild(canvasWrap);

    search.addEventListener("input", function () {
      state.topologySearch = search.value;
      renderTopologySVG(canvasWrap, state.topologyData);
    });

    layout.appendChild(stage);
    renderTopologyInspector(layout, data);
    container.appendChild(layout);
  }

  /* ── Defense Operations & Live Stream View ─────────────────────────────── */
  function renderStreamFeedList(feedWrap) {
    if (!feedWrap) return;
    feedWrap.textContent = "";
    var filtered = [];
    for (var i = 0; i < state.streamEvents.length; i += 1) {
      var ev = state.streamEvents[i];
      if (state.streamFilter !== "all") {
        if (state.streamFilter === "wake" && ev.kind !== "anomaly_wake") continue;
        if (state.streamFilter === "enforcement" && ev.kind !== "enforcement_update") continue;
        if (state.streamFilter === "mission" && ev.kind !== "mission_progress" && ev.kind !== "audit_complete") continue;
        if (state.streamFilter === "intrusion" && ev.kind !== "intrusion") continue;
      }
      filtered.push(ev);
    }
    if (filtered.length === 0) {
      feedWrap.appendChild(el("div", "empty-state", msg("dashboard.stream.empty", "Waiting for live events")));
      return;
    }
    for (var j = 0; j < filtered.length; j += 1) {
      var item = filtered[j];
      var row = el("div", "stream-item");
      var meta = el("div", "stream-item-meta");
      meta.appendChild(el("span", "status-tag mono", item.kind || "info"));
      if (item.target) {
        meta.appendChild(el("span", "mono", item.target));
      }
      meta.appendChild(el("span", "mono tabular-nums", item.timestamp || ""));
      row.appendChild(meta);
      if (item.severity) {
        row.appendChild(renderLevelBadge(item.severity));
      } else {
        row.appendChild(el("span", "pill-badge pill-neutral", "EVENT"));
      }
      row.appendChild(el("span", "", item.summary || ""));
      feedWrap.appendChild(row);
    }
  }

  function refreshDefenseQuietly() {
    if (state.activeRoute.kind !== "defense") return;
    fetchJSON("/api/v1/defense")
      .then(function (payload) {
        if (state.activeRoute.kind === "defense") {
          renderDefenseView(document.getElementById("view-content"), payload);
        }
      })
      .catch(function () { return; });
  }

  function renderDefenseView(container, data) {
    if (!container) return;
    state.defenseData = data;
    container.textContent = "";

    var caps = (data && data.capabilities) || {};
    var ad = (data && data.auto_defense) || {};

    if (data && data.recent_events && state.streamEvents.length === 0) {
      state.streamEvents = data.recent_events.slice(0, 100);
    }

    var hdr = el("div", "page-header");
    hdr.appendChild(el("h1", "page-title", msg("dashboard.page.defense", "Defense console")));
    hdr.appendChild(el("span", caps.interactive ? "pill-badge pill-pass" : "status-tag",
      caps.interactive ? msg("dashboard.defense.interactive", "Interactive console enabled") : msg("dashboard.defense.read_only", "Read-only mode")));
    container.appendChild(hdr);

    if (state.defenseToast) {
      var toast = el("div", "toast-banner " + (state.defenseToast.kind === "pass" ? "is-pass" : "is-warning"), state.defenseToast.text);
      toast.setAttribute("role", "status");
      container.appendChild(toast);
    }

    var metrics = el("div", "metrics-grid");
    var mList = [
      [msg("dashboard.metric.defense_mode", "Defense mode"), data.effective_mode || "observe"],
      [msg("dashboard.metric.pending_actions", "Pending approvals"), String(data.pending_count || 0)],
      [msg("dashboard.metric.active_rules", "Active rules"), String(data.active_count || 0)],
      [msg("dashboard.metric.auto_wakes", "Autonomous wakes"), String(ad.total_wakes || 0)]
    ];
    for (var m = 0; m < mList.length; m += 1) {
      var mCard = el("div", "surface-card-md");
      mCard.appendChild(el("span", "metric-label", mList[m][0]));
      mCard.appendChild(el("span", "metric-value tabular-nums", mList[m][1]));
      metrics.appendChild(mCard);
    }
    container.appendChild(metrics);

    /* Kill-Switch & Policy Banner */
    if (caps.interactive && caps.enforcement_enabled) {
      var ks = el("div", data.stopped ? "killswitch-bar is-stopped" : "killswitch-bar");
      var ksLeft = el("div", "");
      ksLeft.appendChild(el("strong", "", data.stopped ? "Emergency stop active · observe mode" : "Enforcement active · mode " + (data.effective_mode || "observe")));
      ks.appendChild(ksLeft);

      var ksRight = el("div", "action-row-btns");
      if (data.stopped) {
        var resumeBtn = el("button", "btn btn-pass btn-sm", msg("dashboard.action.resume_enforcement", "Resume enforcement"));
        resumeBtn.type = "button";
        resumeBtn.addEventListener("click", function () {
          resumeBtn.disabled = true;
          postJSON("/api/v1/enforcement/on", {})
            .then(function () {
              state.defenseToast = { kind: "pass", text: "Enforcement resumed" };
              refreshDefenseQuietly();
            })
            .catch(function (err) {
              state.defenseToast = { kind: "warning", text: err.message || "Resume failed" };
              refreshDefenseQuietly();
            });
        });
        ksRight.appendChild(resumeBtn);
      } else if (!state.confirmStopOpen) {
        var stopBtn = el("button", "btn btn-warning btn-sm", msg("dashboard.action.stop_enforcement", "Stop enforcement"));
        stopBtn.type = "button";
        stopBtn.addEventListener("click", function () {
          state.confirmStopOpen = true;
          renderDefenseView(container, state.defenseData);
        });
        ksRight.appendChild(stopBtn);
      } else {
        var confirmBtn = el("button", "btn btn-warning btn-sm", msg("dashboard.action.confirm_stop", "Confirm stop"));
        confirmBtn.type = "button";
        confirmBtn.addEventListener("click", function () {
          confirmBtn.disabled = true;
          state.confirmStopOpen = false;
          postJSON("/api/v1/enforcement/off", {})
            .then(function (res) {
              state.defenseToast = { kind: "warning", text: "Enforcement stopped · " + String(res.rolled_back || 0) + " rolled back" };
              refreshDefenseQuietly();
            })
            .catch(function (err) {
              state.defenseToast = { kind: "warning", text: err.message || "Stop failed" };
              refreshDefenseQuietly();
            });
        });
        var cancelBtn = el("button", "btn btn-sm", msg("dashboard.action.cancel", "Cancel"));
        cancelBtn.type = "button";
        cancelBtn.addEventListener("click", function () {
          state.confirmStopOpen = false;
          renderDefenseView(container, state.defenseData);
        });
        ksRight.appendChild(confirmBtn);
        ksRight.appendChild(cancelBtn);
      }
      ks.appendChild(ksRight);
      container.appendChild(ks);
    }

    var grid = el("div", "defense-grid");
    grid.id = "defense-root";
    var leftStack = el("div", "defense-stack");
    var rightStack = el("div", "defense-stack");

    /* Pending Approvals */
    var pendingPanel = el("section", "defense-panel");
    var pHead = el("div", "section-head");
    pHead.appendChild(el("h2", "section-heading", msg("dashboard.section.pending_queue", "Pending approvals")));
    pHead.appendChild(el("span", "status-tag tabular-nums", String((data.pending_actions || []).length)));
    pendingPanel.appendChild(pHead);

    var pendingList = data.pending_actions || [];
    if (pendingList.length === 0) {
      pendingPanel.appendChild(el("div", "empty-state", msg("dashboard.defense.empty_queue", "No pending approvals")));
    } else {
      pendingList.forEach(function (act) {
        var row = el("div", "action-row");
        var top = el("div", "action-row-top");
        top.appendChild(el("strong", "mono", act.kind + " · " + act.subject));
        top.appendChild(el("span", "pill-badge pill-warning", act.status));
        row.appendChild(top);

        var meta = el("div", "action-row-meta mono");
        meta.appendChild(el("span", "", act.target_id));
        meta.appendChild(el("span", "", act.short_id));
        if (act.reason) meta.appendChild(el("span", "", act.reason));
        row.appendChild(meta);

        if (caps.interactive && act.can_approve) {
          var btns = el("div", "action-row-btns");
          var appBtn = el("button", "btn btn-primary btn-sm", msg("dashboard.action.approve", "Approve"));
          appBtn.type = "button";
          appBtn.addEventListener("click", function () {
            appBtn.disabled = true;
            postJSON("/api/v1/enforcement/" + encodeURIComponent(act.id) + "/approve", {})
              .then(function () {
                state.defenseToast = { kind: "pass", text: "Approved " + act.short_id };
                refreshDefenseQuietly();
              })
              .catch(function (err) {
                state.defenseToast = { kind: "warning", text: err.message || "Approve failed" };
                refreshDefenseQuietly();
              });
          });
          var denyBtn = el("button", "btn btn-sm", msg("dashboard.action.deny", "Deny"));
          denyBtn.type = "button";
          denyBtn.addEventListener("click", function () {
            denyBtn.disabled = true;
            postJSON("/api/v1/enforcement/" + encodeURIComponent(act.id) + "/deny", {})
              .then(function () {
                state.defenseToast = { kind: "warning", text: "Denied " + act.short_id };
                refreshDefenseQuietly();
              })
              .catch(function (err) {
                state.defenseToast = { kind: "warning", text: err.message || "Deny failed" };
                refreshDefenseQuietly();
              });
          });
          btns.appendChild(appBtn);
          btns.appendChild(denyBtn);
          row.appendChild(btns);
        }
        pendingPanel.appendChild(row);
      });
    }
    leftStack.appendChild(pendingPanel);

    /* Active Rules */
    var activePanel = el("section", "defense-panel");
    var aHead = el("div", "section-head");
    aHead.appendChild(el("h2", "section-heading", msg("dashboard.section.active_rules", "Active rules")));
    aHead.appendChild(el("span", "status-tag tabular-nums", String((data.active_actions || []).length)));
    activePanel.appendChild(aHead);

    var activeList = data.active_actions || [];
    if (activeList.length === 0) {
      activePanel.appendChild(el("div", "empty-state", msg("dashboard.defense.empty_rules", "No active enforcement rules")));
    } else {
      activeList.forEach(function (act) {
        var row = el("div", "action-row");
        var top = el("div", "action-row-top");
        top.appendChild(el("strong", "mono", act.kind + " · " + act.subject));
        top.appendChild(el("span", "pill-badge pill-pass", act.status));
        row.appendChild(top);

        var meta = el("div", "action-row-meta mono");
        meta.appendChild(el("span", "", act.target_id));
        meta.appendChild(el("span", "", act.short_id));
        if (act.expires_at) meta.appendChild(el("span", "", "TTL " + act.expires_at));
        row.appendChild(meta);

        if (caps.interactive && act.can_rollback) {
          var btns = el("div", "action-row-btns");
          var rbBtn = el("button", "btn btn-warning btn-sm", msg("dashboard.action.rollback", "Rollback"));
          rbBtn.type = "button";
          rbBtn.addEventListener("click", function () {
            rbBtn.disabled = true;
            postJSON("/api/v1/enforcement/" + encodeURIComponent(act.id) + "/rollback", { reason: "Operator rollback from web console" })
              .then(function () {
                state.defenseToast = { kind: "pass", text: "Rolled back " + act.short_id };
                refreshDefenseQuietly();
              })
              .catch(function (err) {
                state.defenseToast = { kind: "warning", text: err.message || "Rollback failed" };
                refreshDefenseQuietly();
              });
          });
          btns.appendChild(rbBtn);
          row.appendChild(btns);
        }
        activePanel.appendChild(row);
      });
    }
    leftStack.appendChild(activePanel);

    /* Autonomous Wakes */
    var wakePanel = el("section", "defense-panel");
    var wHead = el("div", "section-head");
    wHead.appendChild(el("h2", "section-heading", msg("dashboard.section.recent_wakes", "Autonomous wakes")));
    wHead.appendChild(el("span", "status-tag", ad.mode || "observe"));
    wakePanel.appendChild(wHead);

    var wakes = data.recent_wakes || [];
    if (wakes.length === 0) {
      wakePanel.appendChild(el("div", "empty-state", msg("dashboard.defense.empty_wakes", "No autonomous wakes recorded")));
    } else {
      wakes.forEach(function (w) {
        var row = el("div", "action-row");
        var top = el("div", "action-row-top");
        top.appendChild(el("strong", "", w.category + " · " + w.target_id));
        top.appendChild(el("span", "status-tag", w.status));
        row.appendChild(top);
        var meta = el("div", "action-row-meta mono");
        if (w.source_ip) meta.appendChild(el("span", "", w.source_ip));
        meta.appendChild(el("span", "", "WAF " + String(w.waf_actions || 0) + " · FW " + String(w.firewall_actions || 0)));
        meta.appendChild(el("span", "", w.timestamp));
        row.appendChild(meta);
        if (w.summary) row.appendChild(el("p", "page-meta", w.summary));
        wakePanel.appendChild(row);
      });
    }
    leftStack.appendChild(wakePanel);

    /* Mission Runner Panel (interactive mode) */
    if (caps.interactive && caps.missions_enabled) {
      var missionPanel = el("section", "defense-panel");
      var mHead = el("div", "section-head");
      mHead.appendChild(el("h2", "section-heading", msg("dashboard.section.mission_runner", "Mission runner")));
      mHead.appendChild(el("span", "pill-badge pill-accent", "DRY-RUN DEFAULT"));
      missionPanel.appendChild(mHead);

      var form = el("div", "mission-form");
      var row1 = el("div", "mission-form-row");
      var targetInput = document.createElement("input");
      targetInput.type = "text";
      targetInput.className = "search-input";
      targetInput.placeholder = "Target host or ID";
      targetInput.setAttribute("aria-label", "Target host or ID");
      if (data.known_targets && data.known_targets.length > 0) {
        targetInput.value = data.known_targets[0];
      }
      var modeSel = document.createElement("select");
      modeSel.className = "select-input";
      modeSel.setAttribute("aria-label", "Defend mode");
      [["posture", "Posture"], ["hunt", "Hunt"], ["ir", "IR"]].forEach(function (opt) {
        var o = document.createElement("option");
        o.value = opt[0];
        o.textContent = opt[1];
        modeSel.appendChild(o);
      });
      row1.appendChild(targetInput);
      row1.appendChild(modeSel);
      form.appendChild(row1);

      var row2 = el("div", "mission-form-row");
      var auditBtn = el("button", "btn btn-primary btn-sm", msg("dashboard.action.run_audit", "Run audit"));
      auditBtn.type = "button";
      auditBtn.addEventListener("click", function () {
        auditBtn.disabled = true;
        postJSON("/api/v1/missions/audit", { only_new: false })
          .then(function () {
            state.defenseToast = { kind: "pass", text: "Audit mission started" };
            refreshDefenseQuietly();
          })
          .catch(function (err) {
            state.defenseToast = { kind: "warning", text: err.message || "Audit failed to start" };
            refreshDefenseQuietly();
          });
      });

      var defendBtn = el("button", "btn btn-sm", msg("dashboard.action.run_defend", "Run defend"));
      defendBtn.type = "button";
      defendBtn.addEventListener("click", function () {
        var tgt = targetInput.value.trim();
        if (!tgt) {
          state.defenseToast = { kind: "warning", text: "Target is required" };
          renderDefenseView(container, state.defenseData);
          return;
        }
        defendBtn.disabled = true;
        postJSON("/api/v1/missions/defend", { target: tgt, mode: modeSel.value, dry_run: true })
          .then(function () {
            state.defenseToast = { kind: "pass", text: "Dry-run defend mission queued for " + tgt };
            refreshDefenseQuietly();
          })
          .catch(function (err) {
            state.defenseToast = { kind: "warning", text: err.message || "Defend failed to start" };
            refreshDefenseQuietly();
          });
      });

      var wakeBtn = el("button", "btn btn-sm", msg("dashboard.action.run_wake", "Run dry-run wake"));
      wakeBtn.type = "button";
      wakeBtn.addEventListener("click", function () {
        wakeBtn.disabled = true;
        postJSON("/api/v1/missions/wake", { target_id: targetInput.value.trim() || "local", dry_run: true })
          .then(function () {
            state.defenseToast = { kind: "pass", text: "Anomaly wake mission queued" };
            refreshDefenseQuietly();
          })
          .catch(function (err) {
            state.defenseToast = { kind: "warning", text: err.message || "Wake failed to start" };
            refreshDefenseQuietly();
          });
      });

      row2.appendChild(auditBtn);
      row2.appendChild(defendBtn);
      if (caps.auto_defense_enabled) {
        row2.appendChild(wakeBtn);
      }
      form.appendChild(row2);
      missionPanel.appendChild(form);

      var jobs = data.missions || [];
      if (jobs.length > 0) {
        var jList = el("div", "surface-block");
        jobs.slice(0, 6).forEach(function (j) {
          var jRow = el("div", "action-row");
          var jTop = el("div", "action-row-top");
          jTop.appendChild(el("span", "mono", j.kind + " · " + (j.target || "all")));
          jTop.appendChild(el("span", "status-tag", j.status));
          jRow.appendChild(jTop);
          if (j.summary || j.error) {
            jRow.appendChild(el("span", "page-meta", j.summary || j.error));
          }
          jList.appendChild(jRow);
        });
        missionPanel.appendChild(jList);
      }
      rightStack.appendChild(missionPanel);
    }

    /* Live Event Stream Panel */
    var streamPanel = el("section", "defense-panel");
    var sHead = el("div", "section-head");
    sHead.appendChild(el("h2", "section-heading", msg("dashboard.section.live_stream", "Live event stream")));
    var sBtns = el("div", "action-row-btns");
    var pauseBtn = el("button", "btn btn-sm", state.streamPaused ? msg("dashboard.action.resume_stream", "Resume") : msg("dashboard.action.pause_stream", "Pause"));
    pauseBtn.type = "button";
    pauseBtn.addEventListener("click", function () {
      state.streamPaused = !state.streamPaused;
      updateStreamPill(state.streamPaused ? "paused" : (state.streamSource ? "live" : "polling"));
      renderDefenseView(container, state.defenseData);
    });
    var clearBtn = el("button", "btn btn-sm", msg("dashboard.action.clear_stream", "Clear"));
    clearBtn.type = "button";
    clearBtn.addEventListener("click", function () {
      state.streamEvents = [];
      renderStreamFeedList(document.getElementById("defense-stream-feed"));
    });
    sBtns.appendChild(pauseBtn);
    sBtns.appendChild(clearBtn);
    sHead.appendChild(sBtns);
    streamPanel.appendChild(sHead);

    var sFilters = el("div", "filter-pills");
    [
      ["all", "All"],
      ["intrusion", "Intrusion"],
      ["wake", "Wake"],
      ["enforcement", "Enforcement"],
      ["mission", "Mission"]
    ].forEach(function (sf) {
      var pill = el("button", state.streamFilter === sf[0] ? "filter-pill is-selected" : "filter-pill", sf[1]);
      pill.type = "button";
      pill.addEventListener("click", function () {
        state.streamFilter = sf[0];
        renderDefenseView(container, state.defenseData);
      });
      sFilters.appendChild(pill);
    });
    streamPanel.appendChild(sFilters);

    var feedWrap = el("div", "stream-feed");
    feedWrap.id = "defense-stream-feed";
    renderStreamFeedList(feedWrap);
    streamPanel.appendChild(feedWrap);
    rightStack.appendChild(streamPanel);

    grid.appendChild(leftStack);
    grid.appendChild(rightStack);
    container.appendChild(grid);
  }

  /* ── Findings, Traps, Recon Views ──────────────────────────────────────── */
  function renderFindingsList(listWrap) {
    listWrap.textContent = "";
    var q = state.searchQuery.toLowerCase().trim();
    var filtered = [];
    for (var i = 0; i < state.findingsCache.length; i += 1) {
      var item = state.findingsCache[i];
      if (state.filterActiveOnly) {
        if (item.status === "fixed" || item.status === "accepted" || item.status === "allowlisted") {
          continue;
        }
      }
      if (q) {
        var hay = [
          item.title,
          item.short_id,
          item.rule_id,
          item.asset_label,
          item.severity_label,
          item.vuln ? item.vuln.cve : ""
        ].join(" ").toLowerCase();
        if (hay.indexOf(q) === -1) {
          continue;
        }
      }
      filtered.push(item);
    }

    if (filtered.length === 0) {
      listWrap.appendChild(el("div", "surface-card empty-state", msg("ask.no_matches", "No matching findings")));
      return;
    }

    for (var j = 0; j < filtered.length; j += 1) {
      listWrap.appendChild(renderFindingCard(filtered[j], false));
    }
  }

  function renderFindingsView(container, data) {
    container.textContent = "";
    state.findingsCache = (data && data.findings) || [];

    var hdr = el("div", "page-header");
    hdr.appendChild(el("h1", "page-title", msg("dashboard.page.findings", "Findings")));
    hdr.appendChild(el("span", "page-meta tabular-nums", String(state.findingsCache.length)));
    container.appendChild(hdr);

    var bar = el("div", "filter-bar");
    var input = document.createElement("input");
    input.type = "search";
    input.id = "findings-search";
    input.className = "search-input";
    input.placeholder = msg("dashboard.search.findings", "Filter by host, rule, CVE, or ID");
    input.setAttribute("aria-label", input.placeholder);
    input.value = state.searchQuery;
    bar.appendChild(input);

    var pills = el("div", "filter-pills");
    var activeBtn = el("button", state.filterActiveOnly ? "filter-pill is-selected" : "filter-pill", msg("dashboard.action.filter_active", "Active"));
    activeBtn.type = "button";
    var allBtn = el("button", !state.filterActiveOnly ? "filter-pill is-selected" : "filter-pill", msg("dashboard.action.filter_all", "All"));
    allBtn.type = "button";
    pills.appendChild(activeBtn);
    pills.appendChild(allBtn);
    bar.appendChild(pills);
    container.appendChild(bar);

    var stack = el("div", "finding-cards-stack");
    container.appendChild(stack);
    renderFindingsList(stack);

    input.addEventListener("input", function () {
      state.searchQuery = input.value;
      renderFindingsList(stack);
    });
    activeBtn.addEventListener("click", function () {
      state.filterActiveOnly = true;
      activeBtn.classList.add("is-selected");
      allBtn.classList.remove("is-selected");
      renderFindingsList(stack);
    });
    allBtn.addEventListener("click", function () {
      state.filterActiveOnly = false;
      allBtn.classList.add("is-selected");
      activeBtn.classList.remove("is-selected");
      renderFindingsList(stack);
    });
  }

  function renderFindingDetailView(container, finding) {
    container.textContent = "";
    var hdr = el("div", "page-header");
    var backBtn = el("a", "btn", msg("dashboard.nav.back", "Back to findings"));
    backBtn.setAttribute("href", "/?view=findings");
    backBtn.setAttribute("data-view-link", "findings");
    backBtn.insertBefore(createIcon("back"), backBtn.firstChild);
    hdr.appendChild(backBtn);
    hdr.appendChild(el("span", "page-meta mono tabular-nums", finding.short_id));
    container.appendChild(hdr);

    container.appendChild(renderFindingCard(finding, true));
  }

  function renderTrapsView(container, data) {
    container.textContent = "";
    if (data.active_intrusions && data.active_intrusions.length > 0) {
      for (var i = 0; i < data.active_intrusions.length; i += 1) {
        container.appendChild(renderIntrusionCard(data.active_intrusions[i]));
      }
    }

    var hdr = el("div", "page-header");
    hdr.appendChild(el("h1", "page-title", msg("dashboard.page.traps", "Canary traps")));
    hdr.appendChild(el("span", "page-meta tabular-nums", String((data.traps || []).length)));
    container.appendChild(hdr);

    var traps = data.traps || [];
    if (traps.length === 0) {
      container.appendChild(el("div", "surface-card empty-state", msg("dashboard.traps.empty", "No decoys issued")));
    } else {
      var stack = el("div", "finding-cards-stack");
      for (var j = 0; j < traps.length; j += 1) {
        var t = traps[j];
        var card = el("article", "surface-card");
        var top = el("div", "finding-card-header");
        top.appendChild(el("h3", "finding-card-title", t.tier_label + " · " + t.host));
        top.appendChild(el("span", "status-tag mono", t.plugin_id));
        card.appendChild(top);
        card.appendChild(el("p", "finding-card-sub mono", t.location));
        var epBlock = el("div", "surface-block remediation-block");
        epBlock.appendChild(el("span", "detail-kv-key", msg("dashboard.field.endpoint", "Callback")));
        epBlock.appendChild(el("span", "remediation-commands mono", t.defanged_url));
        card.appendChild(epBlock);
        var foot = el("div", "finding-card-footer");
        foot.appendChild(el("span", "mono tabular-nums", t.id + " · " + t.created_date));
        card.appendChild(foot);
        stack.appendChild(card);
      }
      container.appendChild(stack);
    }

    if (data.diff_preview && data.diff_preview.length > 0) {
      container.appendChild(el("h2", "section-heading", msg("dashboard.section.diff_preview", "Change preview")));
      var diffCard = el("div", "surface-card diff-box");
      for (var d = 0; d < data.diff_preview.length; d += 1) {
        var dl = data.diff_preview[d];
        var cls = "diff-line diff-context";
        if (dl.kind === "add") {
          cls = "diff-line diff-add";
        } else if (dl.kind === "remove") {
          cls = "diff-line diff-remove";
        }
        diffCard.appendChild(el("div", cls, dl.text));
      }
      container.appendChild(diffCard);
    }
  }

  function renderReconChartSVG(series) {
    var svg = svgEl("svg", {
      viewBox: "0 0 560 132",
      class: "recon-chart-svg",
      role: "img",
      "aria-label": msg("dashboard.section.recon_trend", "Seven-day activity")
    });
    svg.appendChild(svgEl("path", { class: "chart-rules", d: "M6 10H554 M6 54H554 M6 98H554" }));
    for (var i = 0; i < series.length; i += 1) {
      var pt = series[i];
      var baseX = 24 + i * 76;
      var h1 = Math.floor((pt.current_pct * 88) / 100);
      var h2 = Math.floor((pt.prior_pct * 88) / 100);

      var r2 = svgEl("rect", { x: baseX, y: 98 - h2, width: 14, height: h2, class: "svg-bar-s2" });
      r2.appendChild(svgEl("title", {}, pt.label + " · " + pt.prior_hits));
      svg.appendChild(r2);

      var r1 = svgEl("rect", { x: baseX + 18, y: 98 - h1, width: 14, height: h1, class: "svg-bar-s1" });
      r1.appendChild(svgEl("title", {}, pt.label + " · " + pt.current_hits));
      svg.appendChild(r1);

      svg.appendChild(svgEl("text", {
        x: baseX + 16,
        y: 118,
        "text-anchor": "middle",
        class: "svg-chart-label"
      }, pt.label));
    }
    return svg;
  }

  function renderReconView(container, data) {
    container.textContent = "";
    var hdr = el("div", "page-header");
    hdr.appendChild(el("h1", "page-title", msg("dashboard.page.recon", "Recon digest")));
    hdr.appendChild(el("span", "page-meta tabular-nums", data.title || ""));
    container.appendChild(hdr);

    if (data.series && data.series.length > 0) {
      var chartCard = el("section", "surface-card");
      chartCard.appendChild(el("h2", "finding-card-title", msg("dashboard.section.recon_trend", "Seven-day activity")));
      var legend = el("div", "chart-legend");
      var s1Wrap = el("span", "");
      s1Wrap.appendChild(el("span", "legend-swatch legend-series-1"));
      s1Wrap.appendChild(document.createTextNode(msg("dashboard.chart.current_week", "Current 7 d")));
      var s2Wrap = el("span", "");
      s2Wrap.appendChild(el("span", "legend-swatch legend-series-2"));
      s2Wrap.appendChild(document.createTextNode(msg("dashboard.chart.prior_week", "Prior 7 d")));
      legend.appendChild(s1Wrap);
      legend.appendChild(s2Wrap);
      chartCard.appendChild(legend);
      chartCard.appendChild(renderReconChartSVG(data.series));
      container.appendChild(chartCard);
    }

    container.appendChild(el("h2", "section-heading", data.severity || "RECON"));

    var rows = data.rows || [];
    if (rows.length === 0) {
      container.appendChild(el("div", "surface-card empty-state", msg("recon.empty", "No external decoy hits")));
      return;
    }

    var tableCard = el("div", "surface-card recon-table-wrap");
    var table = el("table", "recon-table");
    var thead = document.createElement("thead");
    var hr = document.createElement("tr");
    hr.appendChild(el("th", "", msg("recon.col.asn", "ASN")));
    hr.appendChild(el("th", "num-col", msg("recon.col.hits", "Hits")));
    hr.appendChild(el("th", "", msg("recon.col.top_path", "Top path")));
    hr.appendChild(el("th", "num-col", msg("recon.col.vs_last_week", "vs last week")));
    thead.appendChild(hr);
    table.appendChild(thead);

    var tbody = document.createElement("tbody");
    for (var i = 0; i < rows.length; i += 1) {
      var tr = document.createElement("tr");
      tr.appendChild(el("td", "mono", rows[i].asn));
      tr.appendChild(el("td", "num-col tabular-nums", String(rows[i].hits)));
      tr.appendChild(el("td", "mono", rows[i].top_path));
      tr.appendChild(el("td", "num-col tabular-nums", rows[i].delta_label));
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    tableCard.appendChild(table);
    container.appendChild(tableCard);
  }

  /* ── SSE Live Stream Management ────────────────────────────────────────── */
  function updateStreamPill(mode) {
    var pill = document.getElementById("stream-status-pill");
    var label = document.getElementById("stream-status-label");
    if (!pill || !label) return;
    pill.classList.remove("is-live", "is-paused");
    if (mode === "live") {
      pill.classList.add("is-live");
      label.textContent = msg("dashboard.stream.live", "Live");
    } else if (mode === "paused") {
      pill.classList.add("is-paused");
      label.textContent = msg("dashboard.stream.paused", "Paused");
    } else {
      label.textContent = msg("dashboard.stream.polling", "Polling");
    }
  }

  function handleIncomingStreamEvent(rawEvent) {
    if (state.streamPaused) return;
    var ev;
    try {
      ev = JSON.parse(rawEvent.data);
    } catch (_e) {
      return;
    }
    if (!ev || ev.kind === "connected") return;
    state.streamEvents.unshift(ev);
    if (state.streamEvents.length > 200) {
      state.streamEvents.length = 200;
    }
    if (state.activeRoute.kind === "defense") {
      renderStreamFeedList(document.getElementById("defense-stream-feed"));
    }
    if (state.streamRefreshTimer) return;
    state.streamRefreshTimer = window.setTimeout(function () {
      state.streamRefreshTimer = null;
      if (state.activeRoute.kind === "defense") {
        refreshDefenseQuietly();
      } else if (state.activeRoute.kind === "topology") {
        fetchJSON("/api/v1/topology")
          .then(function (payload) {
            if (state.activeRoute.kind === "topology" && topologySignature(payload) !== state.topologySig) {
              renderTopologyView(document.getElementById("view-content"), payload);
            }
          })
          .catch(function () { return; });
      }
    }, 600);
  }

  function initEventStream() {
    var params = new URLSearchParams(window.location.search || "");
    if (params.get("stream") === "off" || (window.navigator && window.navigator.webdriver)) {
      updateStreamPill("paused");
      return;
    }
    if (typeof window.EventSource !== "function" || state.streamSource) {
      return;
    }
    try {
      var es = new window.EventSource("/api/v1/stream");
      state.streamSource = es;
      es.addEventListener("connected", function () {
        if (!state.streamPaused) updateStreamPill("live");
      });
      ["intrusion", "anomaly_wake", "enforcement_update", "mission_progress", "audit_complete", "info"].forEach(function (evName) {
        es.addEventListener(evName, handleIncomingStreamEvent);
      });
      es.onerror = function () {
        if (es.readyState === 2 || (window.EventSource && es.readyState === window.EventSource.CLOSED)) {
          es.close();
          state.streamSource = null;
          if (!state.streamPaused) updateStreamPill("polling");
          return;
        }
        if (!state.streamPaused) updateStreamPill("polling");
      };
    } catch (_e) {
      updateStreamPill("polling");
    }
  }

  /* ── Router & Global Bindings ──────────────────────────────────────────── */
  function resolveRoute(pathname, search) {
    if (pathname.indexOf("/findings/") === 0) {
      var id = decodeURIComponent(pathname.slice("/findings/".length)).replace(/\/+$/, "");
      if (id) {
        return { kind: "finding_detail", id: id, nav: "findings" };
      }
    }
    var params = new URLSearchParams(search || "");
    var v = params.get("view") || "overview";
    if (v === "topology" || v === "findings" || v === "defense" || v === "traps" || v === "recon") {
      return { kind: v, nav: v };
    }
    return { kind: "overview", nav: "overview" };
  }

  var navigation = 0;
  function navigateTo(url, pushHistory) {
    var request = ++navigation;
    var parsed = new URL(url, window.location.origin);
    if (pushHistory) {
      window.history.pushState({}, "", parsed.pathname + parsed.search);
    }
    var route = resolveRoute(parsed.pathname, parsed.search);
    state.activeRoute = route;
    setActiveNav(route.nav);

    var container = document.getElementById("view-content");
    if (!container) {
      return;
    }

    setLoading(true);
    var endpoint = "/api/v1/overview";
    if (route.kind === "topology") {
      endpoint = "/api/v1/topology";
    } else if (route.kind === "findings") {
      endpoint = "/api/v1/findings";
    } else if (route.kind === "finding_detail") {
      endpoint = "/api/v1/findings/" + encodeURIComponent(route.id);
    } else if (route.kind === "defense") {
      endpoint = "/api/v1/defense";
    } else if (route.kind === "traps") {
      endpoint = "/api/v1/traps";
    } else if (route.kind === "recon") {
      endpoint = "/api/v1/recon";
    }

    Promise.all([loadI18n(), fetchJSON(endpoint)])
      .then(function (results) {
        if (request !== navigation) return;
        var payload = results[1];
        if (route.kind === "topology") {
          state.topologyViewBox = null;
          renderTopologyView(container, payload);
        } else if (route.kind === "findings") {
          renderFindingsView(container, payload);
        } else if (route.kind === "finding_detail") {
          renderFindingDetailView(container, payload);
        } else if (route.kind === "defense") {
          renderDefenseView(container, payload);
        } else if (route.kind === "traps") {
          renderTrapsView(container, payload);
        } else if (route.kind === "recon") {
          renderReconView(container, payload);
        } else {
          renderOverviewView(container, payload);
        }
        setLoading(false);
        if (pushHistory) window.scrollTo(0, 0);
      })
      .catch(function (err) {
        if (request !== navigation) return;
        setLoading(false);
        if (err && err.status === 404) {
          showOperationalError(container, msg("dashboard.state.not_found", "Finding not found"));
        } else {
          showOperationalError(container, msg("dashboard.state.load_failed", "Telemetry load failed"));
        }
      });
  }

  function openSheet(open) {
    var backdrop = document.getElementById("appearance-backdrop");
    if (!backdrop) {
      return;
    }
    if (backdrop.hidden === !open) return;
    backdrop.hidden = !open;
    var shell = document.querySelector(".app-shell");
    if (shell) shell.inert = open;
    var focusTarget = document.getElementById(open ? "btn-close-sheet" : "btn-appearance");
    if (focusTarget) focusTarget.focus();
  }

  function bindGlobalEvents() {
    document.addEventListener("click", function (ev) {
      var copyBtn = ev.target.closest ? ev.target.closest(".remediation-block .copy-cmd-btn") : null;
      if (copyBtn) {
        var cmds = copyBtn.getAttribute("data-commands") || "";
        if (cmds && navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(cmds).then(function () {
            var copiedText = msg("dashboard.action.copied", "Copied");
            copyBtn.setAttribute("title", copiedText);
            copyBtn.setAttribute("aria-label", copiedText);
          });
        }
        return;
      }

      var findingLink = ev.target.closest ? ev.target.closest("a[data-nav-finding]") : null;
      if (findingLink && ev.button === 0 && !ev.metaKey && !ev.ctrlKey && !ev.shiftKey && !ev.altKey) {
        ev.preventDefault();
        navigateTo(findingLink.getAttribute("href"), true);
        return;
      }

      var viewLink = ev.target.closest ? ev.target.closest("a[data-view-link], a.nav-tab[data-view]") : null;
      if (viewLink && ev.button === 0 && !ev.metaKey && !ev.ctrlKey && !ev.shiftKey && !ev.altKey) {
        ev.preventDefault();
        navigateTo(viewLink.getAttribute("href"), true);
        return;
      }

      var themeBtn = ev.target.closest ? ev.target.closest("[data-set-theme]") : null;
      if (themeBtn) {
        applyAppearance(
          themeBtn.getAttribute("data-set-theme"),
          readAppearancePreference("kyuu.accent", "data-accent"),
          readAppearancePreference("kyuu.accentStyle", "data-accent-style")
        );
        return;
      }

      var accentBtn = ev.target.closest ? ev.target.closest("[data-set-accent]") : null;
      if (accentBtn) {
        applyAppearance(
          readAppearancePreference("kyuu.theme", "data-theme"),
          accentBtn.getAttribute("data-set-accent"),
          readAppearancePreference("kyuu.accentStyle", "data-accent-style")
        );
        return;
      }

      var styleBtn = ev.target.closest ? ev.target.closest("[data-set-style]") : null;
      if (styleBtn) {
        applyAppearance(
          readAppearancePreference("kyuu.theme", "data-theme"),
          readAppearancePreference("kyuu.accent", "data-accent"),
          styleBtn.getAttribute("data-set-style")
        );
      }
    });

    var btnSidebar = document.getElementById("btn-sidebar-toggle");
    if (btnSidebar) {
      btnSidebar.addEventListener("click", function () {
        var shell = document.querySelector(".app-shell");
        if (!shell) return;
        var collapsed = shell.classList.toggle("is-sidebar-collapsed");
        safeStorageSet("kyuu.sidebar", collapsed ? "collapsed" : "expanded");
      });
    }

    var btnApp = document.getElementById("btn-appearance");
    if (btnApp) {
      btnApp.addEventListener("click", function () {
        openSheet(true);
      });
    }

    var btnClose = document.getElementById("btn-close-sheet");
    if (btnClose) {
      btnClose.addEventListener("click", function () {
        openSheet(false);
      });
    }

    var backdrop = document.getElementById("appearance-backdrop");
    if (backdrop) {
      backdrop.addEventListener("click", function (ev) {
        if (ev.target === backdrop) {
          openSheet(false);
        }
      });
    }

    var btnRefresh = document.getElementById("btn-refresh");
    if (btnRefresh) {
      btnRefresh.addEventListener("click", function () {
        navigateTo(window.location.pathname + window.location.search, false);
      });
    }

    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape") {
        openSheet(false);
      }
    });

    window.addEventListener("popstate", function () {
      navigateTo(window.location.pathname + window.location.search, false);
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    initAppearance();
    bindGlobalEvents();
    state.activeRoute = resolveRoute(window.location.pathname, window.location.search);

    if (document.getElementById("findings-search") ||
        document.getElementById("topology-root") ||
        document.getElementById("defense-root")) {
      navigateTo(window.location.pathname + window.location.search, false);
    } else {
      loadI18n().catch(function () { return; });
    }
  });

  window.addEventListener("load", function () {
    window.setTimeout(initEventStream, 0);
  });

  window.addEventListener("pagehide", function () {
    if (state.streamSource && typeof state.streamSource.close === "function") {
      state.streamSource.close();
      state.streamSource = null;
    }
  });
})();
