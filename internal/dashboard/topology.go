package dashboard

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/topology"
)

// TopologyLayerInfo describes one horizontal layout column in the Web Console SVG topology graph.
type TopologyLayerInfo struct {
	Layer int    `json:"layer"`
	Title string `json:"title"`
	Count int    `json:"count"`
}

// TopologyResponse is returned by GET /api/v1/topology and SSR /?view=topology.
type TopologyResponse struct {
	GeneratedAt string              `json:"generated_at"`
	Interactive bool                `json:"interactive"`
	Graph       topology.AssetGraph `json:"graph"`
	Layers      []TopologyLayerInfo `json:"layers"`
}

var topologyLayerTitles = []string{
	0: "Threats",
	1: "Edge & CDN",
	2: "Domains",
	3: "Hosts & AD",
	4: "Proxies & ports",
	5: "Workloads & decoys",
}

func (s *Server) buildTopology(ctx context.Context, opts topology.FilterOptions) (TopologyResponse, error) {
	facts, err := s.cfg.Store.ListFacts(ctx, "", "")
	if err != nil {
		return TopologyResponse{}, err
	}
	findings, err := s.cfg.Store.ListFindings(ctx, store.FindingFilter{})
	if err != nil {
		return TopologyResponse{}, err
	}
	return s.topologyOf(ctx, facts, findings, opts, true)
}

// topologyOf draws the assets of facts and findings, with the stored enforcement, and with the decoys and who touched them.
func (s *Server) topologyOf(ctx context.Context, facts []core.Fact, findings []core.Finding, opts topology.FilterOptions, withDecoys bool) (TopologyResponse, error) {
	now := s.now()
	var issuedTraps []core.IssuedTrap
	var trapEvents []core.TrapTriggerEvent
	if withDecoys {
		var err error
		if issuedTraps, err = s.cfg.Store.ListTraps(ctx, "", false); err != nil {
			return TopologyResponse{}, err
		}
		if trapEvents, err = s.cfg.Store.ListTrapEvents(ctx, store.TrapEventFilter{
			ExcludeSelfTest: true,
			Brief:           true,
			Since:           now.Add(-14 * 24 * time.Hour),
			Until:           now,
		}); err != nil {
			return TopologyResponse{}, err
		}
	}
	enforcementRecs, err := s.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Limit: 200})
	if err != nil {
		return TopologyResponse{}, err
	}

	var anomalies []anomaly.AnomalyEvent
	if s.cfg.Console != nil {
		if snap, sErr := s.cfg.Console.DefenseSnapshot(ctx); sErr == nil && len(snap.RecentAnomalies) > 0 {
			anomalies = snap.RecentAnomalies
		}
	}

	graph := topology.BuildAssetGraphFromInput(topology.GraphInput{
		Facts:       facts,
		Findings:    findings,
		Traps:       issuedTraps,
		TrapEvents:  trapEvents,
		Enforcement: enforcementRecs,
		Anomalies:   anomalies,
		Now:         now,
	})

	if len(opts.Kinds) > 0 || opts.MinRisk != "" || opts.TargetID != "" || opts.Host != "" || opts.Query != "" || opts.IncludeMitigated != nil {
		graph = graph.Filter(opts)
	}

	// Ensure every node and edge label complies with dashboard copy restraint (zero '!' or raw secrets).
	for i := range graph.Nodes {
		graph.Nodes[i].Label = cleanSafeProse(graph.Nodes[i].Label)
		graph.Nodes[i].Sublabel = cleanSafeProse(graph.Nodes[i].Sublabel)
	}
	for i := range graph.Edges {
		graph.Edges[i].Label = cleanSafeProse(graph.Edges[i].Label)
		graph.Edges[i].Evidence = cleanSafeProse(graph.Edges[i].Evidence)
	}

	layerCounts := make(map[int]int, len(topologyLayerTitles))
	for _, n := range graph.Nodes {
		layerCounts[n.Layer]++
	}
	layers := make([]TopologyLayerInfo, len(topologyLayerTitles))
	for idx, title := range topologyLayerTitles {
		layers[idx] = TopologyLayerInfo{
			Layer: idx,
			Title: title,
			Count: layerCounts[idx],
		}
	}

	return TopologyResponse{
		GeneratedAt: now.UTC().Format(time.RFC3339),
		Interactive: s.interactiveEnabled(),
		Graph:       graph,
		Layers:      layers,
	}, nil
}

func (s *Server) handleAPITopology(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api/v1/topology" {
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	q := r.URL.Query()
	var opts topology.FilterOptions
	if rawKind := strings.TrimSpace(q.Get("kind")); rawKind != "" {
		for _, part := range strings.Split(rawKind, ",") {
			if k := strings.ToLower(strings.TrimSpace(part)); k != "" {
				opts.Kinds = append(opts.Kinds, topology.NodeKind(k))
			}
		}
	}
	if rawRisk := strings.ToUpper(strings.TrimSpace(q.Get("risk"))); rawRisk != "" {
		if lvl := core.RiskLevel(rawRisk); lvl.Valid() {
			opts.MinRisk = lvl
		}
	}
	opts.TargetID = strings.TrimSpace(q.Get("target"))
	opts.Host = strings.TrimSpace(q.Get("host"))
	opts.Query = strings.TrimSpace(q.Get("q"))

	resp, err := s.buildTopology(r.Context(), opts)
	if err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, s.bundle.msg(KeyErrorLoadFailed))
		return
	}
	s.writeJSON(w, http.StatusOK, resp)
}
