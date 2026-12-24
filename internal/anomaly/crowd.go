package anomaly

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/tarpit"
)

// signalOneShotSources marks an event about many clients that came for one thing and left.
const signalOneShotSources = "one_shot_sources"

// crowdEvent reports a crowd. It names no single address: none of the clients did much. The kind of requests goes into the
// summary and not into Path, because a block of the crowd has to cover what it tries next.
func crowdEvent(c tarpit.Crowd, at time.Time) AnomalyEvent {
	// Nobody can block clients from everywhere.
	severity, from, network := core.RiskMedium, "everywhere", ""
	if c.Network.IsValid() {
		severity, network = core.RiskHigh, c.Network.String()
		from = network
	}
	ev := AnomalyEvent{
		ID:             "anom_" + core.ComputeFingerprint("anomaly.crowd", from, strconv.FormatInt(at.UnixNano(), 10))[:16],
		ObservedAt:     at.UTC(),
		Source:         SourceAccessLog,
		Category:       CategoryDistributedReplay,
		Severity:       severity,
		Confidence:     84,
		SourceCIDR:     network,
		SourceVerified: network != "",
		Signals:        []string{signalOneShotSources},
		MITRE:          []string{"T1090", "T1595"},
		Metadata: map[string]string{
			"clients": strconv.Itoa(c.Clients), "visitors": strconv.Itoa(c.Visitors),
			"claims": strconv.Itoa(c.Claims), "accepted": strconv.Itoa(c.Accepted),
			"sign_ins": strconv.Itoa(c.SignIns), "guesses": strconv.Itoa(c.Guesses),
			"request": core.SanitizeUntrustedText(c.Method+" "+tarpit.RedactRecoveryToken(c.Route), 160),
		},
	}
	if c.SignIns > 0 {
		ev.MITRE = append(ev.MITRE, "T1110")
	}
	ev.Summary = crowdSummary(c, ev.Metadata["request"])
	return ev
}

func crowdSummary(c tarpit.Crowd, request string) string {
	var did []string
	if c.Claims > 0 {
		did = append(did, fmt.Sprintf("%d asked for an account, a key or the like (%d got it)", c.Claims, c.Accepted))
	}
	if c.SignIns > 0 {
		did = append(did, fmt.Sprintf("%d failed to sign in", c.SignIns))
	}
	if c.Guesses > 0 {
		did = append(did, fmt.Sprintf("%d guessed names", c.Guesses))
	}
	summary := fmt.Sprintf("%d addresses came once and left: %s.", c.Clients, strings.Join(did, ", "))
	if c.Network.IsValid() {
		summary += " Customers of one mobile provider can look the same."
	}
	return summary + " Mostly " + request
}

func prefixText(p netip.Prefix) string {
	if !p.IsValid() {
		return ""
	}
	return p.String()
}
