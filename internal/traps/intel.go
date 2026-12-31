package traps

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

// useIntel is the read/use context added to the Attacker Intel Brief.
type useIntel struct {
	ValueKind   string    // value kind presented (http, postgres, smtp, openai, llm_gateway, backup)
	UseNetwork  string    // network of the using address
	ReadNetwork string    // network that read the value, when the read was observed
	ReadAt      time.Time // time of that read
	Networks    int       // distinct networks that used the same token, this use included
	FirstUseAt  time.Time // earliest earlier use of the same token, if any
}

// eventContext carries what the receiver or protocol listener learned about a decoy value use.
type eventContext struct {
	valueKind string
	external  *externalUse
	served    bool   // the request was a route read answered with per-source values
	inference string // stage of a decoy inference request (core.InferenceStage*), empty for other hits
	login     *LoginUse
}

// collectUseIntel computes network and timing context for an internal decoy use from stored events.
// The current event must already be recorded.
func (r *Receiver) collectUseIntel(ctx context.Context, trap core.IssuedTrap, ev core.TrapTriggerEvent, ec eventContext) useIntel {
	intel := useIntel{
		ValueKind:  ec.valueKind,
		UseNetwork: SourceNetwork(ev.SourceIP),
	}
	if ec.external != nil {
		intel.ReadNetwork = ec.external.ReadNetwork
		intel.ReadAt = ec.external.ReadAt
	}
	networks := make(map[string]bool)
	if intel.UseNetwork != "" {
		networks[intel.UseNetwork] = true
	}
	if r.cfg.Store != nil && strings.TrimSpace(trap.ID) != "" {
		events, err := r.cfg.Store.ListTrapEvents(ctx, store.TrapEventFilter{TrapID: trap.ID, ExcludeSelfTest: true})
		if err == nil {
			for _, prior := range events {
				if prior.PublicScanner || (prior.Kind != core.TrapEventIntrusion && prior.Kind != core.TrapEventExternalValueUsed) {
					continue
				}
				if network := SourceNetwork(prior.SourceIP); network != "" {
					networks[network] = true
				}
				if prior.ID != ev.ID && prior.TriggeredAt.Before(ev.TriggeredAt) &&
					(intel.FirstUseAt.IsZero() || prior.TriggeredAt.Before(intel.FirstUseAt)) {
					intel.FirstUseAt = prior.TriggeredAt
				}
			}
		}
	}
	intel.Networks = len(networks)
	return intel
}

// buildIntelBrief formats the 5-line Attacker Intel Brief: time and host, decoy, the using network,
// the reading network with delay and the number of networks that used the token, then credential,
// client, and request. All URLs and decoy hosts are defanged.
func buildIntelBrief(trap core.IssuedTrap, ev core.TrapTriggerEvent, intel useIntel) string {
	host := firstNonEmpty(trap.Host, ev.Host, trap.TargetID, "Unknown")
	pluginID := firstNonEmpty(trap.PluginID, "unknown_decoy")
	location := firstNonEmpty(trap.Location, ev.RoutePath, "Unknown")
	decoyTarget := core.DefangURL(firstNonEmpty(trap.CallbackURL, trap.DefangedURL))
	if decoyTarget == "" {
		decoyTarget = "Unknown"
	}
	switch intel.ValueKind {
	case "", ValueKindHTTP:
	case ValueKindPostgres, ValueKindSMTP:
		if endpoint := strings.TrimSpace(trap.Metadata[intel.ValueKind+"_endpoint"]); endpoint != "" {
			decoyTarget = intel.ValueKind + " · " + defangHostPort(endpoint)
		} else {
			decoyTarget = intel.ValueKind
		}
	default:
		decoyTarget = intel.ValueKind + " · " + decoyTarget
	}

	ts := ev.TriggeredAt.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	srcIP := nonEmptyOrUnknown(core.SanitizeUntrustedText(ev.SourceIP, 64))
	useNetwork := firstNonEmpty(intel.UseNetwork, "unknown network")
	asn := nonEmptyOrUnknown(core.SanitizeUntrustedText(ev.ASN, 96))
	country := nonEmptyOrUnknown(core.SanitizeUntrustedText(ev.Country, 32))
	cred := nonEmptyOrUnknown(core.SanitizeUntrustedText(firstNonEmpty(ev.CredentialUsed, trap.CredentialHint), 96))
	ua := nonEmptyOrUnknown(core.SanitizeUntrustedText(ev.UserAgent, 160))
	reqSummary := nonEmptyOrUnknown(core.SanitizeUntrustedText(defangAnyEmbeddedURLs(ev.RequestSummary), 180))

	networks := intel.Networks
	if networks < 1 {
		networks = 1
	}
	var readLine string
	if intel.ReadNetwork != "" {
		relation := "different network"
		if intel.ReadNetwork == intel.UseNetwork {
			relation = "same network"
		}
		delay := "unknown"
		if !intel.ReadAt.IsZero() {
			delay = ui.FormatDelay(ts.Sub(intel.ReadAt))
		}
		readLine = fmt.Sprintf("Read by: %s · %s · Delay: %s · Networks using token: %d", intel.ReadNetwork, relation, delay, networks)
	} else {
		readLine = fmt.Sprintf("Networks using token: %d", networks)
		if !intel.FirstUseAt.IsZero() {
			readLine += " · First use: " + ui.FormatDelay(ts.Sub(intel.FirstUseAt)) + " earlier"
		}
	}

	decoy := fmt.Sprintf("%s · %s · %s", sanitizeCopyText(pluginID), sanitizeCopyText(location), sanitizeCopyText(decoyTarget))
	if on := ev.Headers[core.LoginSeenOnHeader]; on != "" {
		decoy = "fake SSH login · tried on " + sanitizeCopyText(on)
	}
	lines := []string{
		fmt.Sprintf("Time: %s · Host: %s", ts.Format(time.RFC3339), sanitizeCopyText(host)),
		"Decoy: " + decoy,
		fmt.Sprintf("Used by: %s · %s · ASN: %s · Country: %s", sanitizeCopyText(srcIP), useNetwork, sanitizeCopyText(asn), sanitizeCopyText(country)),
		readLine,
		fmt.Sprintf("Credential: %s · User-Agent: %s · Request: %s", sanitizeCopyText(cred), sanitizeCopyText(ua), sanitizeCopyText(reqSummary)),
	}
	if ev.Headers[core.LoginSeenOnHeader] != "" {
		lines = lines[:4] // the log of a server has none of the last line, and the name in the decoy goes nowhere
	}
	return strings.Join(lines, "\n")
}
