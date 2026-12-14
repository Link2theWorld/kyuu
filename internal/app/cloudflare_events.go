package app

import (
	"context"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/tarpit"
)

const (
	cloudflareCorrelationWindow = 5 * time.Minute
	cloudflareCorrelationKind   = "cloudflare.security_event_correlation"
)

type edgeObservation struct {
	id, kind string
	at       time.Time
}

func correlateCloudflareEvents(ctx context.Context, st *store.Store, cfg core.CloudflareSecurityEvents, round *auditRound, facts []core.Fact) ([]core.Fact, error) {
	var earliest, latest time.Time
	for _, f := range facts {
		if f.Kind != cloudflare.FactSecurityEvent || f.Collector != cloudflare.SecurityEventsCollectorID {
			continue
		}
		at := edgeFactTime(f)
		if at.IsZero() {
			continue
		}
		if earliest.IsZero() || at.Before(earliest) {
			earliest = at
		}
		if at.After(latest) {
			latest = at
		}
	}
	if earliest.IsZero() {
		return nil, nil
	}
	since, until := earliest.Add(-cloudflareCorrelationWindow), latest.Add(cloudflareCorrelationWindow)
	canaries, err := st.ListTrapEvents(ctx, store.TrapEventFilter{Since: since, Until: until, ExcludeSelfTest: true})
	if err != nil {
		return nil, err
	}
	observations := make(map[netip.Addr][]edgeObservation)
	add := func(source string, observation edgeObservation) {
		if ip, err := netip.ParseAddr(source); err == nil && ip.Zone() == "" && observation.id != "" {
			ip = ip.Unmap()
			observations[ip] = append(observations[ip], observation)
		}
	}
	for _, event := range canaries {
		add(event.SourceIP, edgeObservation{event.ID, "canary", event.TriggeredAt})
	}
	if path := strings.TrimSpace(cfg.TarpitSnapshotPath); path != "" {
		rows, err := tarpit.ReadTelemetrySnapshot(ctx, path, since, until)
		if err != nil {
			if err := round.fail(ctx, sourceRef{kind: core.SourceKindOffline, id: "tarpit-snapshot", collector: "tarpit.telemetry"}, err); err != nil {
				return nil, err
			}
		} else {
			for _, row := range rows {
				add(row.SourceIP, edgeObservation{row.ID, "tarpit", row.RecordedAt})
			}
		}
	}
	for _, events := range observations {
		sort.SliceStable(events, func(i, j int) bool { return events[i].at.Before(events[j].at) })
	}
	var out []core.Fact
	for _, f := range facts {
		if f.Kind != cloudflare.FactSecurityEvent || f.Collector != cloudflare.SecurityEventsCollectorID {
			continue
		}
		at := edgeFactTime(f)
		ip, err := netip.ParseAddr(edgeFactString(f, "source_ip"))
		if at.IsZero() || err != nil {
			continue
		}
		events := observations[ip.Unmap()]
		start, end := at.Add(-cloudflareCorrelationWindow), at.Add(cloudflareCorrelationWindow)
		first := sort.Search(len(events), func(i int) bool { return !events[i].at.Before(start) })
		for i := first; i < len(events) && !events[i].at.After(end); i++ {
			observation := events[i]
			fact := core.NewFact(cloudflare.SecurityEventsCollectorID, f.TargetID, cloudflareCorrelationKind,
				f.ID+":"+observation.kind+":"+observation.id, map[string]any{
					"edge_event_id": f.ID, "zone_id": edgeFactString(f, "zone_id"),
					"source_ip":        ip.Unmap().String(),
					"event_at":         at.UTC().Format(time.RFC3339Nano),
					"matched_event_id": observation.id, "matched_kind": observation.kind,
					"matched_at": observation.at.UTC().Format(time.RFC3339Nano),
				})
			fact.CollectedAt = f.CollectedAt
			out = append(out, fact)
		}
	}
	return out, nil
}

func edgeFactString(f core.Fact, key string) string {
	value, _ := f.Data[key].(string)
	return value
}

func edgeFactTime(f core.Fact) time.Time {
	at, _ := time.Parse(time.RFC3339Nano, edgeFactString(f, "event_at"))
	return at
}
