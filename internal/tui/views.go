package tui

import (
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/i18n"
	"github.com/Link2theWorld/kyuu/internal/topology"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

type linePair struct {
	styled string
	plain  string
}

// Render builds a complete deterministic Frame sized exactly to (width, height).
func (m *Model) Render(width, height int) Frame {
	if width < 60 {
		width = 60
	}
	if height < 16 {
		height = 16
	}

	header := m.renderHeader(width)
	nav := m.renderNavBar(width)
	sep := m.renderDivider(width)
	footer := m.renderFooter(width)

	bodyHeight := height - 4 // header + nav + sep + footer
	if bodyHeight < 6 {
		bodyHeight = 6
	}

	var body []linePair
	switch m.Tab {
	case TabOverview:
		body = m.renderOverview(width, bodyHeight)
	case TabGraph:
		body = m.renderGraphView(width, bodyHeight)
	case TabFindings:
		body = m.renderFindingsView(width, bodyHeight)
	case TabDefense:
		body = m.renderDefenseView(width, bodyHeight)
	case TabEnforcement:
		body = m.renderEnforcementView(width, bodyHeight)
	}
	for len(body) < bodyHeight {
		body = append(body, linePair{plain: "", styled: ""})
	}
	if len(body) > bodyHeight {
		body = body[:bodyHeight]
	}

	all := make([]linePair, 0, height)
	all = append(all, header, nav, sep)
	all = append(all, body...)
	all = append(all, footer)

	if m.Modal != ModalNone {
		all = m.overlayModal(all, width, height)
	}

	frame := Frame{
		Width:      width,
		Height:     len(all),
		Lines:      make([]string, len(all)),
		PlainLines: make([]string, len(all)),
	}
	for i, lp := range all {
		frame.Lines[i] = lp.styled
		frame.PlainLines[i] = lp.plain
	}
	return frame
}

func (m *Model) renderHeader(width int) linePair {
	ztText := "ZT " + m.Snap.ZeroTrust.Summary()
	if strings.TrimSpace(m.Snap.ZeroTrust.Summary()) == "" {
		ztText = "ZT Not assessed"
	}
	intrusions := m.countIntrusionAlerts()
	enfMode := m.Snap.EnforcementStatus.EffectiveMode
	if enfMode == "" {
		enfMode = "observe"
	}
	if m.Snap.EnforcementStatus.Stopped {
		enfMode = "STOPPED"
	}
	ts := ""
	if !m.Snap.GeneratedAt.IsZero() {
		ts = m.Snap.GeneratedAt.UTC().Format("15:04:05Z")
	}
	modeTag := string(m.Theme.Mode)
	if m.ReadOnly {
		modeTag += " · RO"
	}

	leftPlain := fmt.Sprintf(" KYUU · %s · %s", safeCopy(m.Snap.Header, "Console"), ztText)
	if intrusions > 0 {
		leftPlain += fmt.Sprintf(" · INTRUSION %d", intrusions)
	}
	rightPlain := fmt.Sprintf("Enforce: %s · %s · %s ", enfMode, modeTag, ts)
	plain := composeBar(leftPlain, rightPlain, width)

	// Build width-bounded styled version with Myntra chrome surface and semantic badges
	// so visible rune width never exceeds `width` on narrow (60-80 col) terminals.
	if m.Theme.ColorMode == ui.ColorModePlain {
		return linePair{plain: plain, styled: plain}
	}
	var sb strings.Builder
	rem := width
	writeSeg := func(raw string, styleFn func(string) string) {
		if rem <= 0 || raw == "" {
			return
		}
		seg := truncPlain(raw, rem)
		sb.WriteString(styleFn(seg))
		rem -= runeLen(seg)
	}
	writeSeg(" KYUU ", func(s string) string { return m.Theme.StyleAccent(s, true) })
	writeSeg(fmt.Sprintf("· %s · ", safeCopy(m.Snap.Header, "Console")), func(s string) string { return m.Theme.StyleChrome(s, false) })
	writeSeg(ztText, func(s string) string {
		if m.Snap.ZeroTrust.AssessedCount == 0 {
			return m.Theme.StyleMuted(s)
		}
		if m.Snap.ZeroTrust.Score < 80 {
			return m.Theme.StyleWarning(s, true)
		}
		return m.Theme.StyleSuccess(s, true)
	})
	if intrusions > 0 && rem > 1 {
		writeSeg(" ", func(s string) string { return m.Theme.StyleChrome(s, false) })
		writeSeg(fmt.Sprintf(" INTRUSION %d ", intrusions), func(s string) string { return m.Theme.StyleIntrusion(s) })
	}
	if rem > 1 {
		rightFit := truncPlain(rightPlain, rem-1)
		gap := rem - runeLen(rightFit)
		if gap > 0 {
			sb.WriteString(m.Theme.StyleChrome(strings.Repeat(" ", gap), false))
		}
		if m.Snap.EnforcementStatus.Stopped {
			sb.WriteString(m.Theme.StyleWarning(rightFit, true))
		} else {
			sb.WriteString(m.Theme.StyleChrome(rightFit, false))
		}
	} else if rem > 0 {
		sb.WriteString(m.Theme.StyleChrome(strings.Repeat(" ", rem), false))
	}
	return linePair{plain: plain, styled: sb.String()}
}

func (m *Model) renderNavBar(width int) linePair {
	tabs := []Tab{TabOverview, TabGraph, TabFindings, TabDefense, TabEnforcement}
	var plainParts []string
	var styledBuilder strings.Builder
	if m.Theme.ColorMode != ui.ColorModePlain {
		styledBuilder.WriteByte(' ')
	}
	rem := width - 1
	for idx, tb := range tabs {
		lbl := tb.Label()
		if tb == m.Tab {
			p := "▎ " + lbl + " "
			if m.Theme.ColorMode == ui.ColorModePlain {
				p = "[*" + lbl + "]"
			}
			plainParts = append(plainParts, p)
			if m.Theme.ColorMode != ui.ColorModePlain && rem > 0 {
				if idx > 0 && rem > 0 {
					styledBuilder.WriteByte(' ')
					rem--
				}
				if rem > 0 {
					styledBuilder.WriteString(m.Theme.StyleAccent("▎", true))
					rem--
				}
				if rem > 0 {
					seg := truncPlain(" "+lbl+" ", rem)
					styledBuilder.WriteString(m.Theme.StyleSelectedRow(seg))
					rem -= runeLen(seg)
				}
			}
		} else {
			p := "  " + lbl + " "
			plainParts = append(plainParts, p)
			if m.Theme.ColorMode != ui.ColorModePlain && rem > 0 {
				if idx > 0 && rem > 0 {
					styledBuilder.WriteByte(' ')
					rem--
				}
				if rem > 0 {
					seg := truncPlain(p, rem)
					styledBuilder.WriteString(m.Theme.StyleMuted(seg))
					rem -= runeLen(seg)
				}
			}
		}
	}
	plain := fitPlain(" "+strings.Join(plainParts, " "), width)
	if m.Theme.ColorMode == ui.ColorModePlain {
		return linePair{plain: plain, styled: plain}
	}
	return linePair{plain: plain, styled: styledBuilder.String()}
}

func (m *Model) renderDivider(width int) linePair {
	ch := "─"
	if m.Theme.ColorMode == ui.ColorModePlain {
		ch = "-"
	}
	line := strings.Repeat(ch, width)
	return linePair{plain: line, styled: m.Theme.StyleMuted(line)}
}

func (m *Model) renderFooter(width int) linePair {
	if m.SearchActive {
		p := fitPlain(fmt.Sprintf(" /%s_   (Enter apply · Esc cancel)", m.SearchInput), width)
		return linePair{plain: p, styled: m.Theme.StyleAccent(p, true)}
	}
	var hints string
	switch m.Tab {
	case TabOverview:
		hints = " j/k law · Enter inspect · 1-5 tabs · r refresh · m mission · t theme · ? help · q quit"
	case TabGraph:
		hints = " j/k nav · Enter fold · z zoom · f filter · / search · g findings · Esc reset · ? help · q quit"
	case TabFindings:
		hints = " j/k nav · f severity · s active/all · / search · Esc reset · r refresh · ? help · q quit"
	case TabDefense:
		hints = " h/l pane · j/k nav · r refresh · m mission · t theme · ? help · q quit"
	case TabEnforcement:
		hints = " j/k nav · f filter · a approve · d deny · x rollback · o off/on · r refresh · q quit"
	}
	right := ""
	if m.busy {
		right = " [" + safeCopy(m.busyLabel, "busy") + "] "
	} else if m.StatusMsg != "" {
		right = " " + safeCopy(m.StatusMsg, "") + " "
	}
	// Cap status toast width to at most half the bar so hints + status never overflow `width`.
	if maxRight := width / 2; runeLen(right) > maxRight {
		right = truncPlain(right, maxRight)
	}
	plain := composeBar(hints, right, width)
	if m.Theme.ColorMode == ui.ColorModePlain {
		return linePair{plain: plain, styled: plain}
	}
	leftBudget := width - runeLen(right)
	if leftBudget < 0 {
		leftBudget = 0
	}
	rStyled := m.Theme.StyleSuccess(right, false)
	if m.StatusIsErr {
		rStyled = m.Theme.StyleWarning(right, false)
	}
	if m.busy {
		rStyled = m.Theme.StyleAccent(right, true)
	}
	styled := m.Theme.StyleChrome(fitPlain(hints, leftBudget), false) + rStyled
	return linePair{plain: plain, styled: styled}
}

// --- Tab 1: Overview & Zero Trust ---

func (m *Model) renderOverview(width, height int) []linePair {
	var rows []linePair
	activeFindings := 0
	critHigh := 0
	for _, f := range m.Snap.Findings {
		if f.Status.IsActive() {
			activeFindings++
			if f.Severity == core.RiskIntrusion || f.Severity == core.RiskCritical || f.Severity == core.RiskHigh {
				critHigh++
			}
		}
	}

	kpi := fmt.Sprintf(" Hosts: %d   Active Findings: %d (%d crit/high)   Assets: %d   Traps: %d   Enforce: %d active / %d pending",
		m.Snap.HostsScanned, activeFindings, critHigh, m.Snap.Graph.Stats.NodeCount,
		len(m.Snap.Traps), m.Snap.EnforcementStatus.ActiveCount, m.Snap.EnforcementStatus.PendingCount)
	rows = append(rows, m.makeCardLine(kpi, width, true))

	if intr := m.countIntrusionAlerts(); intr > 0 {
		banner := fitPlain(fmt.Sprintf(" INTRUSION ALERT · %d active internal canary trigger(s) · Open Tab 4 Defense to inspect", intr), width)
		rows = append(rows, linePair{plain: banner, styled: m.Theme.StyleIntrusion(banner)})
	}

	rows = append(rows, m.coverageRows(width)...)
	rows = append(rows, m.makeSectionTitle(" Zero Trust 6 Laws · "+m.Snap.ZeroTrust.Summary(), width))

	// 6-segment bar + law rows.
	for i, law := range m.Snap.ZeroTrust.Laws {
		selected := i == m.OverviewLawIdx
		scoreStr := "Not assessed"
		if law.Status != core.ZTNotAssessed {
			scoreStr = fmt.Sprintf("%3d/100  %-7s", law.ResolvedScore(), strings.ToUpper(string(law.Status)))
		}
		summary := safeCopy(law.Summary, "")
		prefix := "  "
		if selected {
			prefix = "▎ "
		}
		raw := fmt.Sprintf("%s%-5s %-24s  %-18s  %s", prefix, law.ID, truncPlain(law.Name, 24), scoreStr, summary)
		plain := fitPlain(raw, width)
		styled := m.styleLawLine(plain, law.Status, selected)
		rows = append(rows, linePair{plain: plain, styled: styled})
	}

	rows = append(rows, m.makeSectionTitle(" Top Priority Active Findings", width))
	topFindings := m.filteredFindings()
	rem := height - len(rows)
	if rem < 1 {
		return rows
	}
	if len(topFindings) == 0 {
		empty := "  No active findings recorded."
		switch {
		case !m.Snap.Audited:
			empty = "  No audit results."
		case len(m.Snap.FailedSources) > 0:
			empty = "  No findings in what was checked."
		}
		rows = append(rows, m.makeMutedLine(empty, width))
		return rows
	}
	for i := 0; i < len(topFindings) && i < rem; i++ {
		f := topFindings[i]
		line := fmt.Sprintf("  %-9s %-10s %-16s %s", f.Severity, safeCopy(f.ShortID(), "-"), truncPlain(safeCopy(f.Asset.Host, "-"), 16), safeCopy(f.Title, f.RuleID))
		plain := fitPlain(line, width)
		rows = append(rows, linePair{plain: plain, styled: m.Theme.StyleRisk(f.Severity, plain)})
	}
	return rows
}

// coverageRows lists what the last audit did not check, at most maxCoverageItems of each kind.
func (m *Model) coverageRows(width int) []linePair {
	const maxCoverageItems = 3
	cat := i18n.Default()
	var rows []linePair
	add := func(text string) {
		for _, line := range wrapText(ui.SanitizeCopy(text), width-2) {
			p := fitPlain(" "+line, width)
			rows = append(rows, linePair{plain: p, styled: m.Theme.StyleWarning(p, false)})
		}
	}
	for i, f := range m.Snap.FailedSources {
		if i == maxCoverageItems {
			add(fmt.Sprintf("Source failed · +%d", len(m.Snap.FailedSources)-i))
			break
		}
		add(cat.T(i18n.KeyAuditSourceFailed, f.Label(), f.Error))
	}
	for i, u := range m.Snap.Unread {
		if i == maxCoverageItems {
			add(fmt.Sprintf("Not read · +%d", len(m.Snap.Unread)-i))
			break
		}
		add(cat.T(i18n.KeyAuditNotRead, u.TargetID, u.Part))
	}
	return rows
}

func (m *Model) styleLawLine(plain string, status core.ZeroTrustStatus, selected bool) string {
	if m.Theme.ColorMode == ui.ColorModePlain {
		return plain
	}
	if selected {
		return m.Theme.StyleSelectedRow(plain)
	}
	switch status {
	case core.ZTPass:
		return m.Theme.StyleSuccess(plain, false)
	case core.ZTPartial, core.ZTFail:
		return m.Theme.StyleWarning(plain, false)
	default:
		return m.Theme.StyleMuted(plain)
	}
}

// --- Tab 2: Interactive Asset Topology Graph ---

func (m *Model) renderGraphView(width, height int) []linePair {
	lines := m.graphRenderedLines()
	if m.GraphCursor >= len(lines) && len(lines) > 0 {
		m.GraphCursor = len(lines) - 1
	}

	filterTag := graphFilterNames[m.GraphFilterIdx]
	zoomTag := ""
	if m.GraphZoomID != "" {
		zoomTag = " · zoom=" + m.GraphZoomID
	}
	searchTag := ""
	if m.GraphSearch != "" {
		searchTag = " · /" + m.GraphSearch
	}
	subHeader := fmt.Sprintf(" Asset Topology · %d nodes · %d edges · filter=%s%s%s",
		m.Snap.Graph.Stats.NodeCount, m.Snap.Graph.Stats.EdgeCount, filterTag, zoomTag, searchTag)

	rows := []linePair{m.makeSectionTitle(subHeader, width)}
	contentH := height - 1
	if contentH < 4 {
		return rows
	}

	split := width >= 96
	leftW := width
	rightW := 0
	if split {
		leftW = (width * 63) / 100
		rightW = width - leftW - 3
	}

	// Maintain scroll window around GraphCursor.
	if m.GraphCursor < m.GraphScroll {
		m.GraphScroll = m.GraphCursor
	}
	if m.GraphCursor >= m.GraphScroll+contentH {
		m.GraphScroll = m.GraphCursor - contentH + 1
	}
	if m.GraphScroll < 0 {
		m.GraphScroll = 0
	}

	leftRows := make([]linePair, 0, contentH)
	for i := m.GraphScroll; i < len(lines) && len(leftRows) < contentH; i++ {
		ln := lines[i]
		selected := i == m.GraphCursor
		prefix := "  "
		if selected {
			prefix = "▎ "
		}
		p := fitPlain(prefix+safeCopy(ln.Text, ""), leftW)
		var s string
		switch {
		case m.Theme.ColorMode == ui.ColorModePlain:
			s = p
		case selected:
			s = m.Theme.StyleSelectedRow(p)
		case ln.IsFold:
			s = m.Theme.StyleAccent(p, false)
		default:
			s = m.Theme.StyleRisk(ln.Risk, p)
		}
		leftRows = append(leftRows, linePair{plain: p, styled: s})
	}

	if !split {
		rows = append(rows, leftRows...)
		return rows
	}

	inspectorRows := m.renderNodeInspector(lines, rightW, contentH)
	return append(rows, joinColumns(leftRows, inspectorRows, leftW, rightW, contentH, m.Theme)...)
}

func (m *Model) renderNodeInspector(lines []topology.RenderedLine, width, height int) []linePair {
	var out []linePair
	node, ok := m.selectedGraphNode(lines)
	if !ok {
		out = append(out, m.makeSectionTitle("Inspector", width))
		out = append(out, m.makeMutedLine("Select a node (or Enter to expand fold).", width))
		return out
	}

	out = append(out, m.makeSectionTitle(fmt.Sprintf("Inspector · [%s] %s", topology.KindTag(node.Kind), node.Label), width))
	out = append(out, m.makeKVLine("ID", node.ID, width))
	out = append(out, m.makeKVLine("Kind", fmt.Sprintf("%s (layer %d)", node.Kind, node.Layer), width))
	out = append(out, m.makeRiskKVLine("Risk", node.Risk, width))
	if node.Exposure != "" {
		out = append(out, m.makeKVLine("Exposure", node.Exposure, width))
	}
	if node.Host != "" {
		out = append(out, m.makeKVLine("Host", node.Host, width))
	}
	if node.Address != "" {
		out = append(out, m.makeKVLine("Address", node.Address, width))
	}
	if len(node.ZeroTrustLaws) > 0 {
		out = append(out, m.makeKVLine("ZT Laws", strings.Join(node.ZeroTrustLaws, ", "), width))
	}
	if len(node.FindingIDs) > 0 {
		out = append(out, m.makeKVLine("Findings", fmt.Sprintf("%d (%s)", node.FindingCount, strings.Join(node.FindingIDs, ", ")), width))
	}
	if len(node.ActionIDs) > 0 {
		out = append(out, m.makeKVLine("Actions", fmt.Sprintf("%d active / %d pending (%s)", node.ActiveActions, node.PendingActions, strings.Join(node.ActionIDs, ", ")), width))
	}

	if len(node.Metadata) > 0 {
		out = append(out, m.makeMutedLine("Metadata:", width))
		keys := make([]string, 0, len(node.Metadata))
		for k := range node.Metadata {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if len(out) >= height-4 {
				break
			}
			out = append(out, m.makeKVLine("  "+k, node.Metadata[k], width))
		}
	}

	inc, outg := m.Snap.Graph.Neighbors(node.ID)
	if len(inc) > 0 && len(out) < height-2 {
		out = append(out, m.makeMutedLine(fmt.Sprintf("Incoming (%d):", len(inc)), width))
		for _, e := range inc {
			if len(out) >= height-1 {
				break
			}
			out = append(out, m.makeMutedLine(fmt.Sprintf("  <- [%s] %s", e.Kind, e.From), width))
		}
	}
	if len(outg) > 0 && len(out) < height-1 {
		out = append(out, m.makeMutedLine(fmt.Sprintf("Outgoing (%d):", len(outg)), width))
		for _, e := range outg {
			if len(out) >= height {
				break
			}
			out = append(out, m.makeMutedLine(fmt.Sprintf("  -> [%s] %s", e.Kind, e.To), width))
		}
	}
	return out
}

// --- Tab 3: Findings & Remediation ---

func (m *Model) renderFindingsView(width, height int) []linePair {
	items := m.filteredFindings()
	if m.FindingCursor >= len(items) && len(items) > 0 {
		m.FindingCursor = len(items) - 1
	}

	statusScope := "active"
	if !m.FindingActiveOnly {
		statusScope = "all"
	}
	var filters []string
	filters = append(filters, "sev="+findingSevFilters[m.FindingSevIdx], "scope="+statusScope)
	if m.FindingLawFilter != "" {
		filters = append(filters, "law="+m.FindingLawFilter)
	}
	if m.FindingHostFilter != "" {
		filters = append(filters, "host="+m.FindingHostFilter)
	}
	if m.FindingSearch != "" {
		filters = append(filters, "/"+m.FindingSearch)
	}
	header := fmt.Sprintf(" Findings (%d) · %s", len(items), strings.Join(filters, " · "))
	rows := []linePair{m.makeSectionTitle(header, width)}

	contentH := height - 1
	if contentH < 4 {
		return rows
	}

	split := width >= 96
	leftW := width
	rightW := 0
	if split {
		leftW = (width * 52) / 100
		rightW = width - leftW - 3
	}

	if m.FindingCursor < m.FindingScroll {
		m.FindingScroll = m.FindingCursor
	}
	if m.FindingCursor >= m.FindingScroll+contentH {
		m.FindingScroll = m.FindingCursor - contentH + 1
	}
	if m.FindingScroll < 0 {
		m.FindingScroll = 0
	}

	leftRows := make([]linePair, 0, contentH)
	if len(items) == 0 {
		leftRows = append(leftRows, m.makeMutedLine("  No findings match the active filter.", leftW))
	} else {
		for i := m.FindingScroll; i < len(items) && len(leftRows) < contentH; i++ {
			f := items[i]
			selected := i == m.FindingCursor
			prefix := "  "
			if selected {
				prefix = "▎ "
			}
			line := fmt.Sprintf("%s%-9s %-14s %s", prefix, f.Severity, truncPlain(safeCopy(f.Asset.Host, "-"), 14), safeCopy(f.Title, f.RuleID))
			p := fitPlain(line, leftW)
			s := m.Theme.StyleRisk(f.Severity, p)
			if selected && m.Theme.ColorMode != ui.ColorModePlain {
				s = m.Theme.StyleSelectedRow(p)
			}
			leftRows = append(leftRows, linePair{plain: p, styled: s})
		}
	}

	if !split {
		return append(rows, leftRows...)
	}

	rightRows := m.renderFindingInspector(items, rightW, contentH)
	return append(rows, joinColumns(leftRows, rightRows, leftW, rightW, contentH, m.Theme)...)
}

func (m *Model) renderFindingInspector(items []core.Finding, width, height int) []linePair {
	var out []linePair
	if len(items) == 0 || m.FindingCursor < 0 || m.FindingCursor >= len(items) {
		out = append(out, m.makeSectionTitle("Finding Detail", width))
		out = append(out, m.makeMutedLine("Select a finding to view evidence and remediation.", width))
		return out
	}
	f := items[m.FindingCursor]
	out = append(out, m.makeSectionTitle("Detail · "+f.ShortID()+" · "+f.RuleID, width))
	out = append(out, m.makeRiskKVLine("Severity", f.Severity, width))
	out = append(out, m.makeKVLine("Status", string(f.Status), width))
	out = append(out, m.makeKVLine("Asset", fmt.Sprintf("%s (%s)", f.Asset.Name, f.Asset.Host), width))
	if f.Asset.Location != "" {
		out = append(out, m.makeKVLine("Location", f.Asset.Location, width))
	}
	out = append(out, m.makeKVLine("Reach", string(f.Reachability.Level), width))
	if exp := safeCopy(f.Explanation, ""); exp != "" {
		for _, wLine := range wrapText(exp, width-2) {
			if len(out) >= height-4 {
				break
			}
			out = append(out, m.makeMutedLine(" "+wLine, width))
		}
	}
	if len(f.AttackPath) > 0 && len(out) < height-3 {
		out = append(out, m.makeSectionTitle("Attack Path", width))
		for idx, step := range f.AttackPath {
			if len(out) >= height-2 {
				break
			}
			out = append(out, m.makeMutedLine(fmt.Sprintf(" %d. %s", idx+1, safeCopy(step, "")), width))
		}
	}
	if plan := m.planRows(f.Remediation, width); len(plan) > 0 && len(out) < height-2 {
		title := "Remediation"
		if id := f.Remediation.TemplateID; id != "" {
			title += " (" + id + ")"
		}
		out = append(out, m.makeSectionTitle(title, width))
		if room := height - len(out); len(plan) > room {
			plan = append(plan[:room-1], m.makeMutedLine("Rest of the fix: kyuu show "+f.ShortID(), width))
		}
		out = append(out, plan...)
	}
	return out
}

// planRows lays out a plan. Commands wrap in the middle of a word, so no character is lost or added.
func (m *Model) planRows(p core.RemediationPlan, width int) []linePair {
	var rows []linePair
	for _, l := range ui.PlanLines(p) {
		if !l.Command {
			for _, w := range wrapText(l.Text, width-2) {
				rows = append(rows, m.makeMutedLine(" "+w, width))
			}
			continue
		}
		mark := " $ "
		for _, line := range strings.Split(l.Text, "\n") {
			line = strings.Map(func(r rune) rune {
				if unicode.IsControl(r) {
					return -1
				}
				return r
			}, line)
			for rest := []rune(line); ; {
				n := min(len(rest), max(width-3, 1))
				row := fitPlain(mark+string(rest[:n]), width)
				rows = append(rows, linePair{plain: row, styled: m.Theme.StyleSuccess(row, false)})
				mark = "   "
				if rest = rest[n:]; len(rest) == 0 {
					break
				}
			}
		}
	}
	return rows
}

// --- Tab 4: Live Defense & Telemetry ---

func (m *Model) renderDefenseView(width, height int) []linePair {
	ad := m.Snap.AutoDefense
	adState := "disabled"
	if ad.Enabled {
		adState = fmt.Sprintf("enabled · mode=%s · waf=%v · fw=%v", ad.Mode, ad.AllowWAFModify, ad.AllowFirewallHotDeploy)
	}
	rows := []linePair{
		m.makeCardLine(fmt.Sprintf(" Auto-Defense: %s · Traps: %d · Trap Events: %d · Anomalies: %d",
			adState, len(m.Snap.Traps), len(m.Snap.TrapEvents), len(m.Snap.Anomalies)), width, true),
	}
	contentH := height - 1
	if contentH < 4 {
		return rows
	}

	split := width >= 96
	leftW := width
	rightW := 0
	if split {
		leftW = width / 2
		rightW = width - leftW - 3
	}

	// Pane 0: Canary Trap Trigger Events.
	trapHeader := " Canary Trap Events"
	if m.DefensePane == 0 {
		trapHeader = "▎ Canary Trap Events (focused)"
	}
	leftRows := []linePair{m.makeSectionTitle(trapHeader, leftW)}
	if len(m.Snap.TrapEvents) == 0 {
		leftRows = append(leftRows, m.makeMutedLine("  No canary trigger events recorded.", leftW))
	} else {
		for i, ev := range m.Snap.TrapEvents {
			if len(leftRows) >= contentH {
				break
			}
			selected := m.DefensePane == 0 && i == m.DefenseCursor
			sev := core.RiskRecon
			if ev.Tier == core.TrapTierInternal || ev.Kind == core.TrapEventIntrusion {
				sev = core.RiskIntrusion
			}
			prefix := "  "
			if selected {
				prefix = "▎ "
			}
			line := fmt.Sprintf("%s%s %-9s %-15s %s", prefix, ev.TriggeredAt.UTC().Format("15:04:05"), sev, truncPlain(safeCopy(ev.SourceIP, "-"), 15), safeCopy(ev.RoutePath, string(ev.Kind)))
			p := fitPlain(line, leftW)
			s := m.Theme.StyleRisk(sev, p)
			if selected && m.Theme.ColorMode != ui.ColorModePlain {
				s = m.Theme.StyleSelectedRow(p)
			}
			leftRows = append(leftRows, linePair{plain: p, styled: s})
		}
	}

	if !split {
		return append(rows, leftRows...)
	}

	// Pane 1: Anomalies / Tarpit / Correlated Stages.
	anHeader := " Anomalies & Tarpit Stream"
	if m.DefensePane == 1 {
		anHeader = "▎ Anomalies & Tarpit Stream (focused)"
	}
	rightRows := []linePair{m.makeSectionTitle(anHeader, rightW)}
	if len(m.Snap.Anomalies) == 0 {
		rightRows = append(rightRows, m.makeMutedLine("  No active anomalies in memory or telemetry DB.", rightW))
	} else {
		for i, an := range m.Snap.Anomalies {
			if len(rightRows) >= contentH {
				break
			}
			selected := m.DefensePane == 1 && i == m.DefenseCursor
			prefix := "  "
			if selected {
				prefix = "▎ "
			}
			line := fmt.Sprintf("%s%s %-8s %-15s %s", prefix, an.ObservedAt.UTC().Format("15:04:05"), an.Severity, truncPlain(safeCopy(an.SourceIP, "-"), 15), safeCopy(string(an.Category), "anomaly"))
			p := fitPlain(line, rightW)
			s := m.Theme.StyleRisk(an.Severity, p)
			if selected && m.Theme.ColorMode != ui.ColorModePlain {
				s = m.Theme.StyleSelectedRow(p)
			}
			rightRows = append(rightRows, linePair{plain: p, styled: s})
		}
	}

	return append(rows, joinColumns(leftRows, rightRows, leftW, rightW, contentH, m.Theme)...)
}

// --- Tab 5: WAF & Firewall Enforcement Console ---

func (m *Model) renderEnforcementView(width, height int) []linePair {
	st := m.Snap.EnforcementStatus
	channels := "none"
	if len(st.Channels) > 0 {
		channels = strings.Join(st.Channels, ", ")
	}
	ks := "normal"
	if st.Stopped {
		ks = "STOPPED (observe)"
	}
	topLine := fmt.Sprintf(" Enforcement · mode=%s (cfg=%s) · kill-switch=%s · active=%d · pending=%d · channels=%s",
		safeCopy(st.EffectiveMode, "observe"), safeCopy(st.ConfiguredMode, "auto"), ks, st.ActiveCount, st.PendingCount, channels)
	rows := []linePair{m.makeCardLine(topLine, width, true)}

	recs := m.filteredEnforcements()
	if m.EnforceCursor >= len(recs) && len(recs) > 0 {
		m.EnforceCursor = len(recs) - 1
	}
	rows = append(rows, m.makeSectionTitle(fmt.Sprintf(" Actions (%d) · filter=%s", len(recs), enforceFilterNames[m.EnforceFilterIdx]), width))

	contentH := height - 2
	if contentH < 4 {
		return rows
	}

	split := width >= 96
	leftW := width
	rightW := 0
	if split {
		leftW = (width * 60) / 100
		rightW = width - leftW - 3
	}

	if m.EnforceCursor < m.EnforceScroll {
		m.EnforceScroll = m.EnforceCursor
	}
	if m.EnforceCursor >= m.EnforceScroll+contentH {
		m.EnforceScroll = m.EnforceCursor - contentH + 1
	}
	if m.EnforceScroll < 0 {
		m.EnforceScroll = 0
	}

	leftRows := make([]linePair, 0, contentH)
	if len(recs) == 0 {
		leftRows = append(leftRows, m.makeMutedLine("  No enforcement actions recorded.", leftW))
	} else {
		for i := m.EnforceScroll; i < len(recs) && len(leftRows) < contentH; i++ {
			rec := recs[i]
			selected := i == m.EnforceCursor
			shortID := rec.ID
			if len(shortID) > 10 {
				shortID = shortID[:10]
			}
			prefix := "  "
			if selected {
				prefix = "▎ "
			}
			line := fmt.Sprintf("%s%-10s %-10s %-18s %s", prefix, truncPlain(safeCopy(shortID, "-"), 10), rec.Status, truncPlain(safeCopy(rec.Kind, "-"), 18), safeCopy(rec.Subject, rec.TargetID))
			p := fitPlain(line, leftW)
			var s string
			switch {
			case m.Theme.ColorMode == ui.ColorModePlain:
				s = p
			case selected:
				s = m.Theme.StyleSelectedRow(p)
			case rec.Status == core.EnforcementActive:
				s = m.Theme.StyleSuccess(p, false)
			case rec.Status == core.EnforcementPending, rec.Status == core.EnforcementApplying:
				s = m.Theme.StyleWarning(p, false)
			default:
				s = m.Theme.StyleMuted(p)
			}
			leftRows = append(leftRows, linePair{plain: p, styled: s})
		}
	}

	if !split {
		return append(rows, leftRows...)
	}

	rightRows := m.renderEnforcementInspector(recs, rightW, contentH)
	return append(rows, joinColumns(leftRows, rightRows, leftW, rightW, contentH, m.Theme)...)
}

func (m *Model) renderEnforcementInspector(recs []core.EnforcementRecord, width, height int) []linePair {
	var out []linePair
	if len(recs) == 0 || m.EnforceCursor < 0 || m.EnforceCursor >= len(recs) {
		out = append(out, m.makeSectionTitle("Action Inspector", width))
		out = append(out, m.makeMutedLine("Select an action to inspect channels, TTL, and controls.", width))
		return out
	}
	rec := recs[m.EnforceCursor]
	out = append(out, m.makeSectionTitle("Action · "+truncPlain(rec.ID, 16), width))
	out = append(out, m.makeKVLine("Status", string(rec.Status), width))
	out = append(out, m.makeKVLine("Kind", rec.Kind, width))
	out = append(out, m.makeKVLine("Target", rec.TargetID, width))
	out = append(out, m.makeKVLine("Subject", rec.Subject, width))
	if len(rec.Channels) > 0 {
		out = append(out, m.makeKVLine("Channels", strings.Join(rec.Channels, ", "), width))
	}
	if rec.ExpiresAt != nil {
		out = append(out, m.makeKVLine("Expires", rec.ExpiresAt.UTC().Format("2006-01-02 15:04Z"), width))
	}
	if rec.Reason != "" {
		out = append(out, m.makeKVLine("Reason", safeCopy(rec.Reason, ""), width))
	}
	about := rec.Summary
	if p := rec.PageRule(); p != nil {
		about = strings.Join(p.Cost(), " ")
	}
	if about != "" && len(out) < height-2 {
		for _, wLine := range wrapText(safeCopy(about, ""), width-2) {
			if len(out) >= height-1 {
				break
			}
			out = append(out, m.makeMutedLine(" "+wLine, width))
		}
	}
	if len(out) < height {
		if m.ReadOnly {
			out = append(out, m.makeMutedLine("Read-only mode active (mutations disabled).", width))
		} else {
			out = append(out, m.makeMutedLine("Keys: [a] Approve  [d] Deny  [x] Rollback  [o] Off/On", width))
		}
	}
	return out
}

// --- Floating Modals ---

func (m *Model) overlayModal(base []linePair, width, height int) []linePair {
	var title string
	var body []string
	switch m.Modal {
	case ModalHelp:
		title = "KYUU TUI Keybindings"
		body = []string{
			"Navigation   1-5 switch tabs · Tab/Shift+Tab cycle · j/k or Up/Down move",
			"Topology     Enter/Space fold · z zoom 2-hop · f filter · / search · g findings",
			"Findings     f severity cycle · s active/all · / search · Esc clear filters",
			"Defense      h/l switch Trap Events and Anomalies stream",
			"Enforcement  a approve · d deny · x rollback · o kill-switch off/on (confirms y/N)",
			"Global       r refresh · m mission (dry-run) · t dark/light Myntra theme · q quit",
			"",
			"Press Esc, Enter, or ? to close.",
		}
	case ModalConfirm:
		title = "Confirm Enforcement Action"
		label := ""
		if m.PendingAction != nil {
			label = safeCopy(m.PendingAction.Label, "")
		}
		body = []string{
			label,
			"",
			"This action writes to the SHA-256 ledger before executing.",
			"Press [y] to confirm, or any other key / Esc to cancel.",
		}
	case ModalMission:
		title = "Trigger Safe Mission (No-LLM Default)"
		body = []string{
			"[1] Run Read-Only Audit (--no-llm)",
			"[2] Run Dry-Run Wake Triage (--mode dry-run --no-llm)",
			"",
			"Press 1 or 2 to start in background, or Esc to cancel.",
		}
	default:
		return base
	}

	boxW := minInt(width-6, 78)
	if boxW < 40 {
		boxW = width - 2
	}
	boxLines := make([]string, 0, len(body)+4)
	top := "┌" + strings.Repeat("─", boxW-2) + "┐"
	bot := "└" + strings.Repeat("─", boxW-2) + "┘"
	divCh := "─"
	if m.Theme.ColorMode == ui.ColorModePlain {
		top = "+" + strings.Repeat("-", boxW-2) + "+"
		bot = "+" + strings.Repeat("-", boxW-2) + "+"
		divCh = "-"
	}
	boxLines = append(boxLines, top)
	boxLines = append(boxLines, frameBoxRow(" "+title, boxW, m.Theme.ColorMode == ui.ColorModePlain))
	boxLines = append(boxLines, frameBoxRow(strings.Repeat(divCh, boxW-4), boxW, m.Theme.ColorMode == ui.ColorModePlain))
	for _, bLine := range body {
		for _, wrapped := range wrapText(bLine, boxW-4) {
			boxLines = append(boxLines, frameBoxRow(" "+wrapped, boxW, m.Theme.ColorMode == ui.ColorModePlain))
		}
	}
	boxLines = append(boxLines, bot)

	startY := maxInt(1, (height-len(boxLines))/2)
	startX := maxInt(0, (width-boxW)/2)
	padLeft := strings.Repeat(" ", startX)

	out := append([]linePair(nil), base...)
	for i, bl := range boxLines {
		row := startY + i
		if row < 0 || row >= len(out) {
			continue
		}
		p := fitPlain(padLeft+bl, width)
		s := p
		if m.Theme.ColorMode != ui.ColorModePlain {
			s = padLeft + m.Theme.StyleOverlay(bl, i == 1)
		}
		out[row] = linePair{plain: p, styled: s}
	}
	return out
}

func frameBoxRow(content string, boxW int, ascii bool) string {
	v := "│"
	if ascii {
		v = "|"
	}
	inner := fitPlain(content, boxW-2)
	return v + inner + v
}

// --- Shared line builders & width utilities ---

func (m *Model) makeCardLine(text string, width int, bold bool) linePair {
	p := fitPlain(safeCopy(text, ""), width)
	return linePair{plain: p, styled: m.Theme.StyleCard(p, bold)}
}

func (m *Model) makeSectionTitle(text string, width int) linePair {
	p := fitPlain(safeCopy(text, ""), width)
	return linePair{plain: p, styled: m.Theme.StylePrimary(p, true)}
}

func (m *Model) makeMutedLine(text string, width int) linePair {
	p := fitPlain(safeCopy(text, ""), width)
	return linePair{plain: p, styled: m.Theme.StyleMuted(p)}
}

func (m *Model) makeKVLine(k, v string, width int) linePair {
	p := fitPlain(fmt.Sprintf(" %-10s %s", k+":", safeCopy(v, "-")), width)
	return linePair{plain: p, styled: m.Theme.StylePrimary(p, false)}
}

func (m *Model) makeRiskKVLine(k string, risk core.RiskLevel, width int) linePair {
	p := fitPlain(fmt.Sprintf(" %-10s %s", k+":", risk), width)
	return linePair{plain: p, styled: m.Theme.StyleRisk(risk, p)}
}

func (m *Model) countIntrusionAlerts() int {
	n := 0
	for _, ev := range m.Snap.TrapEvents {
		if !ev.SelfTest && (ev.Tier == core.TrapTierInternal || ev.Kind == core.TrapEventIntrusion) {
			n++
		}
	}
	return n
}

func joinColumns(left, right []linePair, leftW, rightW, height int, theme Theme) []linePair {
	sep := " │ "
	if theme.ColorMode == ui.ColorModePlain {
		sep = " | "
	}
	sepStyled := theme.StyleMuted(sep)
	out := make([]linePair, 0, height)
	for i := 0; i < height; i++ {
		var lp, rp linePair
		if i < len(left) {
			lp = left[i]
		} else {
			lp = linePair{plain: strings.Repeat(" ", leftW), styled: strings.Repeat(" ", leftW)}
		}
		if i < len(right) {
			rp = right[i]
		} else {
			rp = linePair{plain: strings.Repeat(" ", rightW), styled: strings.Repeat(" ", rightW)}
		}
		out = append(out, linePair{
			plain:  lp.plain + sep + rp.plain,
			styled: lp.styled + sepStyled + rp.styled,
		})
	}
	return out
}

func safeCopy(s, fallback string) string {
	clean := ui.SanitizeCopy(core.SanitizeUntrustedText(s, 240))
	if clean == "" {
		return fallback
	}
	return clean
}

func composeBar(left, right string, width int) string {
	lLen := runeLen(left)
	rLen := runeLen(right)
	if lLen+rLen+1 <= width {
		return left + strings.Repeat(" ", width-lLen-rLen) + right
	}
	if rLen >= width {
		return truncPlain(right, width)
	}
	return truncPlain(left, width-rLen-1) + " " + right
}

func runeLen(s string) int {
	return utf8.RuneCountInString(s)
}

func truncPlain(s string, max int) string {
	if max <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	if max == 1 {
		return string(runes[:1])
	}
	return string(runes[:max-1]) + "…"
}

func fitPlain(s string, width int) string {
	t := truncPlain(s, width)
	diff := width - runeLen(t)
	if diff > 0 {
		return t + strings.Repeat(" ", diff)
	}
	return t
}

func wrapText(s string, width int) []string {
	if width <= 4 {
		return []string{truncPlain(s, width)}
	}
	if strings.TrimSpace(s) == "" {
		return []string{""}
	}
	words := strings.Fields(s)
	var lines []string
	cur := ""
	for _, w := range words {
		if cur == "" {
			cur = truncPlain(w, width)
			continue
		}
		if runeLen(cur)+1+runeLen(w) <= width {
			cur += " " + w
		} else {
			lines = append(lines, cur)
			cur = truncPlain(w, width)
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}
