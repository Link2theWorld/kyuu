/* KYUU Web Dashboard — Offline Client Controller */
(function () {
  "use strict";

  var ALLOWED_THEMES = ["auto", "light", "dark"];
  var ALLOWED_ACCENTS = ["rose", "blue", "purple", "green", "yellow", "monochrome"];
  var ALLOWED_STYLES = ["vivid", "tinted", "soft", "monochrome"];
  var SVG_NS = "http://www.w3.org/2000/svg";

  var state = {
    i18n: null,
    findingsCache: [],
    filterActiveOnly: true,
    searchQuery: ""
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

  function createIcon(kind) {
    var svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 20 20");
    svg.setAttribute("class", "icon-svg");
    svg.setAttribute("aria-hidden", "true");

    if (kind === "high") {
      var c = document.createElementNS(SVG_NS, "circle");
      c.setAttribute("cx", "10");
      c.setAttribute("cy", "10");
      c.setAttribute("r", "6.5");
      var d = document.createElementNS(SVG_NS, "circle");
      d.setAttribute("cx", "10");
      d.setAttribute("cy", "10");
      d.setAttribute("r", "2");
      svg.appendChild(c);
      svg.appendChild(d);
    } else if (kind === "pass") {
      var p = document.createElementNS(SVG_NS, "path");
      p.setAttribute("d", "M4.5 10.5L8.2 14.2L15.5 6.5");
      svg.appendChild(p);
    } else if (kind === "copy") {
      var r1 = document.createElementNS(SVG_NS, "rect");
      r1.setAttribute("x", "7");
      r1.setAttribute("y", "7");
      r1.setAttribute("width", "9");
      r1.setAttribute("height", "9");
      r1.setAttribute("rx", "2");
      var p2 = document.createElementNS(SVG_NS, "path");
      p2.setAttribute("d", "M13 7V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v6a2 2 0 0 0 2 2h2");
      svg.appendChild(r1);
      svg.appendChild(p2);
    } else if (kind === "chevron") {
      svg.setAttribute("class", "icon-svg ai-fold-chevron");
      var ch = document.createElementNS(SVG_NS, "path");
      ch.setAttribute("d", "M7.5 5L12.5 10L7.5 15");
      svg.appendChild(ch);
    } else if (kind === "back") {
      var bk = document.createElementNS(SVG_NS, "path");
      bk.setAttribute("d", "M12.5 5L7.5 10L12.5 15");
      svg.appendChild(bk);
    }
    return svg;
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
        var code = el("code", "", f.commands.join("\n"));
        pre.appendChild(code);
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

  function renderOverviewView(container, data) {
    container.textContent = "";

    /* Pinned active INTRUSION alerts at top */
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
    var arrow = el("span", "", "→");
    arrow.setAttribute("aria-hidden", "true");
    allBtn.appendChild(arrow);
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
        var more = el("a", "more-findings", data.remaining_label + " " + msg("dashboard.action.more_findings", "more to review") + " ");
        more.href = "/?view=findings";
        more.setAttribute("data-view-link", "findings");
        more.appendChild(arrow.cloneNode(true));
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
    input.setAttribute("aria-label", msg("dashboard.search.findings", "Filter by host, rule, CVE, or ID"));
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
    var svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 560 132");
    svg.setAttribute("class", "recon-chart-svg");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", msg("dashboard.section.recon_trend", "Seven-day activity"));

    var rules = document.createElementNS(SVG_NS, "path");
    rules.setAttribute("class", "chart-rules");
    rules.setAttribute("d", "M6 10H554 M6 54H554 M6 98H554");
    svg.appendChild(rules);
    for (var i = 0; i < series.length; i += 1) {
      var pt = series[i];
      var baseX = 24 + i * 76;
      var h1 = Math.floor((pt.current_pct * 88) / 100);
      var h2 = Math.floor((pt.prior_pct * 88) / 100);

      var r2 = document.createElementNS(SVG_NS, "rect");
      r2.setAttribute("x", String(baseX));
      r2.setAttribute("y", String(98 - h2));
      r2.setAttribute("width", "14");
      r2.setAttribute("height", String(h2));
      var title2 = document.createElementNS(SVG_NS, "title");
      title2.textContent = pt.label + " · " + pt.prior_hits;
      r2.appendChild(title2);
      r2.setAttribute("class", "svg-bar-s2");
      svg.appendChild(r2);

      var r1 = document.createElementNS(SVG_NS, "rect");
      r1.setAttribute("x", String(baseX + 18));
      r1.setAttribute("y", String(98 - h1));
      r1.setAttribute("width", "14");
      r1.setAttribute("height", String(h1));
      var title1 = document.createElementNS(SVG_NS, "title");
      title1.textContent = pt.label + " · " + pt.current_hits;
      r1.appendChild(title1);
      r1.setAttribute("class", "svg-bar-s1");
      svg.appendChild(r1);

      var lbl = document.createElementNS(SVG_NS, "text");
      lbl.setAttribute("x", String(baseX + 16));
      lbl.setAttribute("y", "118");
      lbl.setAttribute("text-anchor", "middle");
      lbl.setAttribute("class", "svg-chart-label");
      lbl.textContent = pt.label;
      svg.appendChild(lbl);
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

  function resolveRoute(pathname, search) {
    if (pathname.indexOf("/findings/") === 0) {
      var id = decodeURIComponent(pathname.slice("/findings/".length)).replace(/\/+$/, "");
      if (id) {
        return { kind: "finding_detail", id: id, nav: "findings" };
      }
    }
    var params = new URLSearchParams(search || "");
    var v = params.get("view") || "overview";
    if (v === "findings" || v === "traps" || v === "recon") {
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
    setActiveNav(route.nav);

    var container = document.getElementById("view-content");
    if (!container) {
      return;
    }

    setLoading(true);
    var endpoint = "/api/v1/overview";
    if (route.kind === "findings") {
      endpoint = "/api/v1/findings";
    } else if (route.kind === "finding_detail") {
      endpoint = "/api/v1/findings/" + encodeURIComponent(route.id);
    } else if (route.kind === "traps") {
      endpoint = "/api/v1/traps";
    } else if (route.kind === "recon") {
      endpoint = "/api/v1/recon";
    }

    Promise.all([loadI18n(), fetchJSON(endpoint)])
      .then(function (results) {
        if (request !== navigation) return;
        var payload = results[1];
        if (route.kind === "findings") {
          renderFindingsView(container, payload);
        } else if (route.kind === "finding_detail") {
          renderFindingDetailView(container, payload);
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
    // Direct links to the server-rendered list also need the filter handlers.
    if (document.getElementById("findings-search")) {
      navigateTo(window.location.pathname + window.location.search, false);
      return;
    }
    loadI18n().catch(function () {
      return;
    });
  });
})();
