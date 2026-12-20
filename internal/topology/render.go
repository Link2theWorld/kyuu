package topology

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// RenderOptions controls how RenderGraphLines flattens an AssetGraph into navigable hierarchical lines.
type RenderOptions struct {
	ASCII              bool
	MaxChildrenPerKind int // default 8 when <= 0 (0 disables folding only if Negative? Use <0 for unlimited, 0 -> default 8)
	ExpandedGroups     map[string]bool
	SelectedNodeID     string
	ShowStatsHeader    bool
}

// RenderedLine is one navigable row produced by RenderGraphLines for TUI or plain-text graph output.
type RenderedLine struct {
	NodeID      string         `json:"node_id,omitempty"`
	GroupKey    string         `json:"group_key,omitempty"`
	EdgeKind    EdgeKind       `json:"edge_kind,omitempty"`
	Depth       int            `json:"depth"`
	Text        string         `json:"text"`
	Kind        NodeKind       `json:"kind,omitempty"`
	Risk        core.RiskLevel `json:"risk,omitempty"`
	IsSelected  bool           `json:"is_selected,omitempty"`
	IsFold      bool           `json:"is_fold,omitempty"`
	HiddenCount int            `json:"hidden_count,omitempty"`
	IsHeader    bool           `json:"is_header,omitempty"`
}

// KindTag returns a compact fixed-width badge tag for TUI and plain-text topology trees.
func KindTag(k NodeKind) string {
	switch k {
	case NodeAttackerIP:
		return "ATK"
	case NodeEdgeCDN:
		return "CDN"
	case NodeDomain:
		return "DOM"
	case NodeHost:
		return "HST"
	case NodeADDomain:
		return "AD "
	case NodeProxyRoute:
		return "PRX"
	case NodePortService:
		return "PRT"
	case NodeContainer:
		return "CTR"
	case NodeAIService:
		return "AI "
	case NodeCanaryTrap:
		return "TRP"
	default:
		return "AST"
	}
}

// RenderGraphLines flattens g into an ARTEX-inspired hierarchical asset & threat graph with
// directional edge labels, parent-prefix label collapsing, and per-(parent, kind) folding.
func RenderGraphLines(g AssetGraph, opts RenderOptions) []RenderedLine {
	if len(g.Nodes) == 0 {
		return []RenderedLine{{
			IsHeader: true,
			Text:     "No topology assets discovered yet (run kyuu audit to collect facts)",
		}}
	}

	foldLimit := opts.MaxChildrenPerKind
	if foldLimit == 0 {
		foldLimit = 8
	}

	byID := make(map[string]Node, len(g.Nodes))
	for _, n := range g.Nodes {
		byID[n.ID] = n
	}

	// Build parent -> outgoing edges adjacency and track in-degree for root selection.
	outgoing := make(map[string][]Edge, len(g.Nodes))
	inDegree := make(map[string]int, len(g.Nodes))
	for _, e := range g.Edges {
		if _, ok := byID[e.From]; !ok {
			continue
		}
		if _, ok := byID[e.To]; !ok {
			continue
		}
		outgoing[e.From] = append(outgoing[e.From], e)
		inDegree[e.To]++
	}

	// Roots are nodes with in-degree 0; if cycles leave any component untouched, pick lowest-layer remaining node.
	var roots []Node
	for _, n := range g.Nodes {
		if inDegree[n.ID] == 0 {
			roots = append(roots, n)
		}
	}
	sortNodesForRender(roots)

	var lines []RenderedLine
	if opts.ShowStatsHeader {
		lines = append(lines, RenderedLine{
			IsHeader: true,
			Text: fmt.Sprintf("Topology · %d nodes · %d edges · %d public · %d threats · %d mitigated",
				g.Stats.NodeCount, g.Stats.EdgeCount, g.Stats.PublicEndpoints, g.Stats.AttackerCount, g.Stats.MitigatedCount),
		})
	}

	branchMid, branchEnd, pipeVert, arrow := "├─", "└─", "│ ", "─▶"
	if opts.ASCII {
		branchMid, branchEnd, pipeVert, arrow = "+-", "`-", "| ", "->"
	}

	visitedGlobal := make(map[string]bool, len(g.Nodes))
	foldedSkipped := make(map[string]bool)

	markFoldedSubtree := func(startID string) {
		queue := []string{startID}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			if foldedSkipped[cur] {
				continue
			}
			foldedSkipped[cur] = true
			for _, e := range outgoing[cur] {
				if !foldedSkipped[e.To] {
					queue = append(queue, e.To)
				}
			}
		}
	}

	var walk func(n Node, parent *Node, incoming *Edge, prefix string, isLast bool, depth int, pathSeen map[string]bool)
	walk = func(n Node, parent *Node, incoming *Edge, prefix string, isLast bool, depth int, pathSeen map[string]bool) {
		alreadyVisited := visitedGlobal[n.ID]
		visitedGlobal[n.ID] = true

		connector := ""
		childPrefix := prefix
		if depth > 0 {
			if isLast {
				connector = prefix + branchEnd
				childPrefix = prefix + "  "
			} else {
				connector = prefix + branchMid
				childPrefix = prefix + pipeVert
			}
			if incoming != nil {
				connector += fmt.Sprintf("[%s]%s ", cleanLabel(string(incoming.Kind), 32), arrow)
			} else {
				connector += " "
			}
		}

		displayLabel := cleanLabel(collapseLabel(n, parent), 100)
		riskGlyph := n.Risk.TerminalSymbol()
		if n.Risk == core.RiskIntrusion {
			riskGlyph = "INTRUSION"
		}
		var badges []string
		if n.FindingCount > 0 {
			badges = append(badges, fmt.Sprintf("%df", n.FindingCount))
		}
		if n.ActiveActions > 0 {
			badges = append(badges, fmt.Sprintf("%dact", n.ActiveActions))
		}
		if n.PendingActions > 0 {
			badges = append(badges, fmt.Sprintf("%dpend", n.PendingActions))
		}
		if alreadyVisited && depth > 0 {
			badges = append(badges, "ref")
		}
		suffix := ""
		if len(badges) > 0 {
			suffix = "  (" + strings.Join(badges, " · ") + ")"
		}
		if cleanSub := cleanLabel(n.Sublabel, 80); cleanSub != "" && len(displayLabel) < 42 {
			suffix = " · " + cleanSub + suffix
		}

		text := fmt.Sprintf("%s[%s] %s %s%s", connector, KindTag(n.Kind), riskGlyph, displayLabel, suffix)
		lines = append(lines, RenderedLine{
			NodeID:     n.ID,
			EdgeKind:   edgeKindOf(incoming),
			Depth:      depth,
			Text:       text,
			Kind:       n.Kind,
			Risk:       n.Risk,
			IsSelected: opts.SelectedNodeID != "" && opts.SelectedNodeID == n.ID,
		})

		// Avoid re-expanding shared nodes or cycles deeper in the tree.
		if alreadyVisited || pathSeen[n.ID] || depth >= 8 {
			return
		}
		edges := outgoing[n.ID]
		if len(edges) == 0 {
			return
		}

		// Group outgoing children by child NodeKind for ARTEX-style deterministic folding.
		type childItem struct {
			edge Edge
			node Node
		}
		grouped := make(map[NodeKind][]childItem)
		var kindOrder []NodeKind
		for _, e := range edges {
			cn, ok := byID[e.To]
			if !ok {
				continue
			}
			if _, seen := grouped[cn.Kind]; !seen {
				kindOrder = append(kindOrder, cn.Kind)
			}
			grouped[cn.Kind] = append(grouped[cn.Kind], childItem{edge: e, node: cn})
		}
		sort.Slice(kindOrder, func(i, j int) bool {
			li, lj := LayerForKind(kindOrder[i]), LayerForKind(kindOrder[j])
			if li != lj {
				return li < lj
			}
			return kindOrder[i] < kindOrder[j]
		})

		type renderEntry struct {
			isFold      bool
			item        childItem
			groupKey    string
			foldKind    NodeKind
			hiddenCount int
		}
		var entries []renderEntry
		for _, k := range kindOrder {
			items := grouped[k]
			sort.Slice(items, func(i, j int) bool {
				if items[i].node.Risk.Weight() != items[j].node.Risk.Weight() {
					return items[i].node.Risk.Weight() > items[j].node.Risk.Weight()
				}
				if items[i].node.FindingCount != items[j].node.FindingCount {
					return items[i].node.FindingCount > items[j].node.FindingCount
				}
				return items[i].node.ID < items[j].node.ID
			})
			groupKey := n.ID + "::" + string(k)
			expanded := opts.ExpandedGroups != nil && opts.ExpandedGroups[groupKey]
			visibleCount := len(items)
			if foldLimit > 0 && !expanded && visibleCount > foldLimit {
				visibleCount = foldLimit
			}
			for idx := 0; idx < visibleCount; idx++ {
				entries = append(entries, renderEntry{item: items[idx]})
			}
			if hidden := len(items) - visibleCount; hidden > 0 {
				for idx := visibleCount; idx < len(items); idx++ {
					markFoldedSubtree(items[idx].node.ID)
				}
				entries = append(entries, renderEntry{
					isFold:      true,
					groupKey:    groupKey,
					foldKind:    k,
					hiddenCount: hidden,
				})
			}
		}

		nextPath := make(map[string]bool, len(pathSeen)+1)
		for k, v := range pathSeen {
			nextPath[k] = v
		}
		nextPath[n.ID] = true

		for idx, ent := range entries {
			lastChild := idx == len(entries)-1
			if ent.isFold {
				conn := childPrefix + branchMid
				if lastChild {
					conn = childPrefix + branchEnd
				}
				lines = append(lines, RenderedLine{
					GroupKey:    ent.groupKey,
					Depth:       depth + 1,
					Text:        fmt.Sprintf("%s … +%d more %s (Enter to expand)", conn, ent.hiddenCount, ent.foldKind),
					Kind:        ent.foldKind,
					IsFold:      true,
					HiddenCount: ent.hiddenCount,
					IsSelected:  opts.SelectedNodeID != "" && opts.SelectedNodeID == ent.groupKey,
				})
				continue
			}
			edgeCopy := ent.item.edge
			nodeCopy := n
			walk(ent.item.node, &nodeCopy, &edgeCopy, childPrefix, lastChild, depth+1, nextPath)
		}
	}

	for idx, r := range roots {
		walk(r, nil, nil, "", idx == len(roots)-1, 0, map[string]bool{})
	}

	// Render any disconnected/cyclic components whose nodes all had in-degree > 0.
	var remaining []Node
	for _, n := range g.Nodes {
		if !visitedGlobal[n.ID] && !foldedSkipped[n.ID] {
			remaining = append(remaining, n)
		}
	}
	sortNodesForRender(remaining)
	for idx, r := range remaining {
		if visitedGlobal[r.ID] || foldedSkipped[r.ID] {
			continue
		}
		walk(r, nil, nil, "", idx == len(remaining)-1, 0, map[string]bool{})
	}

	return lines
}

func sortNodesForRender(nodes []Node) {
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Layer != nodes[j].Layer {
			return nodes[i].Layer < nodes[j].Layer
		}
		if nodes[i].Risk.Weight() != nodes[j].Risk.Weight() {
			return nodes[i].Risk.Weight() > nodes[j].Risk.Weight()
		}
		return nodes[i].ID < nodes[j].ID
	})
}

func collapseLabel(n Node, parent *Node) string {
	if parent == nil {
		return n.Label
	}
	// Strip duplicated host prefix from proxy routes when hanging directly under that domain.
	if n.Kind == NodeProxyRoute && parent.Kind == NodeDomain && strings.HasPrefix(n.Label, parent.Label) {
		trimmed := strings.TrimPrefix(n.Label, parent.Label)
		if trimmed != "" {
			return trimmed
		}
	}
	return n.Label
}

func edgeKindOf(e *Edge) EdgeKind {
	if e == nil {
		return ""
	}
	return e.Kind
}
