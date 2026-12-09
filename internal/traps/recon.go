package traps

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// BuildReconDigest queries external decoy hits from SQLite for the 24-hour window ending at windowEnd
// alongside the 7-day-prior 24-hour baseline window to compute daily ASN stats, hit counts, top paths,
// and 7-day delta without ever firing an IntrusionAlert (PRD Sections 5.1, 5.2, 11.8).
func BuildReconDigest(ctx context.Context, st *store.Store, windowEnd time.Time) (*core.ReconDigest, error) {
	if st == nil {
		return nil, errors.New("traps: store is required to build recon digest")
	}
	if windowEnd.IsZero() {
		windowEnd = time.Now().UTC()
	} else {
		windowEnd = windowEnd.UTC()
	}
	windowStart := windowEnd.Add(-24 * time.Hour)
	prevEnd := windowEnd.Add(-7 * 24 * time.Hour)
	prevStart := windowStart.Add(-7 * 24 * time.Hour)
	return BuildReconDigestForWindow(ctx, st, windowStart, windowEnd, prevStart, prevEnd)
}

// BuildReconDigestForWindow builds a ReconDigest over [windowStart, windowEnd] compared against [prevStart, prevEnd].
func BuildReconDigestForWindow(
	ctx context.Context,
	st *store.Store,
	windowStart, windowEnd time.Time,
	prevStart, prevEnd time.Time,
) (*core.ReconDigest, error) {
	if st == nil {
		return nil, errors.New("traps: store is required to build recon digest")
	}
	windowStart = windowStart.UTC()
	windowEnd = windowEnd.UTC()

	currentEvents, err := st.ListTrapEvents(ctx, store.TrapEventFilter{
		Tier:            core.TrapTierExternal,
		Kind:            core.TrapEventRecon,
		ExcludeSelfTest: true,
		Since:           windowStart,
		Until:           windowEnd,
	})
	if err != nil {
		return nil, err
	}

	var prevEvents []core.TrapTriggerEvent
	if !prevStart.IsZero() && !prevEnd.IsZero() {
		prevEvents, err = st.ListTrapEvents(ctx, store.TrapEventFilter{
			Tier:            core.TrapTierExternal,
			Kind:            core.TrapEventRecon,
			ExcludeSelfTest: true,
			Since:           prevStart.UTC(),
			Until:           prevEnd.UTC(),
		})
		if err != nil {
			return nil, err
		}
	}

	digest := AggregateReconDigest(currentEvents, prevEvents, windowStart, windowEnd)
	return &digest, nil
}

type asnAccumulator struct {
	asn       string
	hits      int
	uniqueIPs map[string]bool
	pathHits  map[string]int
}

// AggregateReconDigest deterministically aggregates external recon events into a PRD 11.8 ReconDigest,
// strictly excluding self-tests, public secret-scanner verifications, and internal canary events.
func AggregateReconDigest(
	currentEvents []core.TrapTriggerEvent,
	prevWeekEvents []core.TrapTriggerEvent,
	windowStart, windowEnd time.Time,
) core.ReconDigest {
	windowStart = windowStart.UTC()
	windowEnd = windowEnd.UTC()

	prevHitsByASN := make(map[string]int)
	for _, ev := range prevWeekEvents {
		if !isEligibleReconEvent(ev) {
			continue
		}
		prevHitsByASN[normalizeASNLabel(ev.ASN)]++
	}

	topPaths := make(map[string]int)
	byASNMap := make(map[string]*asnAccumulator)
	totalHits := 0

	for _, ev := range currentEvents {
		if !isEligibleReconEvent(ev) {
			continue
		}
		totalHits++
		asn := normalizeASNLabel(ev.ASN)
		routePath := normalizeReconPath(ev.RoutePath)
		topPaths[routePath]++

		acc := byASNMap[asn]
		if acc == nil {
			acc = &asnAccumulator{
				asn:       asn,
				uniqueIPs: make(map[string]bool),
				pathHits:  make(map[string]int),
			}
			byASNMap[asn] = acc
		}
		acc.hits++
		if ip := strings.TrimSpace(ev.SourceIP); ip != "" && !strings.EqualFold(ip, "Unknown") {
			acc.uniqueIPs[ip] = true
		} else {
			acc.uniqueIPs["Unknown"] = true
		}
		acc.pathHits[routePath]++
	}

	stats := make([]core.ReconASNStat, 0, len(byASNMap))
	for asn, acc := range byASNMap {
		stats = append(stats, core.ReconASNStat{
			ASN:           asn,
			Hits:          acc.hits,
			TopPath:       pickTopPath(acc.pathHits),
			UniqueIPs:     len(acc.uniqueIPs),
			PrevWeekDelta: acc.hits - prevHitsByASN[asn],
		})
	}

	sort.Slice(stats, func(i, j int) bool {
		if stats[i].Hits != stats[j].Hits {
			return stats[i].Hits > stats[j].Hits
		}
		if stats[i].UniqueIPs != stats[j].UniqueIPs {
			return stats[i].UniqueIPs > stats[j].UniqueIPs
		}
		return stats[i].ASN < stats[j].ASN
	})

	var topPathsOut map[string]int
	if len(topPaths) > 0 {
		topPathsOut = topPaths
	}

	digestID := "recon_" + core.ComputeFingerprint(
		"recon.digest",
		windowStart.Format(time.RFC3339Nano),
		windowEnd.Format(time.RFC3339Nano),
	)[:16]

	return core.ReconDigest{
		ID:          digestID,
		Severity:    core.RiskRecon,
		WindowStart: windowStart,
		WindowEnd:   windowEnd,
		TotalHits:   totalHits,
		TopPaths:    topPathsOut,
		ByASN:       stats,
	}
}

func isEligibleReconEvent(ev core.TrapTriggerEvent) bool {
	if ev.SelfTest || ev.PublicScanner {
		return false
	}
	if ev.Tier != core.TrapTierExternal {
		return false
	}
	return ev.Kind == "" || ev.Kind == core.TrapEventRecon
}

func normalizeASNLabel(raw string) string {
	cleaned := core.SanitizeUntrustedText(strings.TrimSpace(raw), 128)
	if cleaned == "" || strings.EqualFold(cleaned, "unknown") {
		return "Unknown"
	}
	return cleaned
}

func normalizeReconPath(raw string) string {
	cleaned := core.SanitizeUntrustedText(strings.TrimSpace(raw), 256)
	if cleaned == "" {
		return "/"
	}
	return cleaned
}

func pickTopPath(pathHits map[string]int) string {
	bestPath := "/"
	bestCount := -1
	for p, count := range pathHits {
		if count > bestCount || (count == bestCount && p < bestPath) {
			bestPath = p
			bestCount = count
		}
	}
	return bestPath
}
