package anomaly

import (
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/tarpit"
)

// Notice is something in a log that the owner of the server should hear about although it is no attack by itself. It does
// not wake the defense, and nobody gets blocked for it.
type Notice struct {
	Rule     string    // one of those in core for live findings
	At       time.Time // of the request that it is about, which can be an earlier one
	TargetID string
	Hostname string // the site
	LogHost  string // see MetaLogHost
	Client   string // the client that it is about, see core.ClientKey. Empty for more than one
	Evidence map[string]any
	// Log is the access log. Method and Page are what the clients of a crowd ask for, if that is one thing.
	Log, Method, Page string
}

// signUpsToTell is how many accounts one client registers within the long window of the detector before the owner hears
// about it. The people behind one address seldom register that many.
const signUpsToTell = 5

// refusalsToTell is how many times in a row the site turns down the password or key of one client before the owner hears
// about it.
const refusalsToTell = 100

// accessNotices returns what the owner should hear about after a request.
func accessNotices(entry *parsedAccessLog, assessment *tarpit.DetectionAssessment) []Notice {
	var out []Notice
	client := core.ClientKey(entry.SourceIP)
	request := core.SanitizeUntrustedText(entry.Method+" "+tarpit.RedactRecoveryToken(entry.Path), 160)
	if assessment.SignUps >= signUpsToTell {
		out = append(out, Notice{Rule: core.RuleLiveSignUps, Client: client, Evidence: map[string]any{"count": assessment.SignUps, "request": request}})
	}
	if assessment.Refused >= refusalsToTell && !sharedSource(entry.SourceIP) {
		out = append(out, Notice{Rule: core.RuleLiveRefused, Client: client, Evidence: map[string]any{"count": assessment.Refused, "request": request}})
	}
	if change := tarpit.GatewayChange(entry.Method, entry.Path); change != "" && entry.StatusCode >= 200 && entry.StatusCode < 300 && !sharedSource(entry.SourceIP) {
		out = append(out, Notice{Rule: core.RuleLiveGatewayChange, Client: client, Evidence: map[string]any{"change": change, "request": request}})
	}
	if assessment.GuessedIn > 0 && !assessment.ManyPeople && !entry.Unsure && !sharedSource(entry.SourceIP) {
		out = append(out, Notice{Rule: core.RuleLiveSignedIn, Client: client, Evidence: map[string]any{"count": assessment.GuessedIn, "request": request}})
	}
	for _, f := range assessment.Given {
		n := Notice{Rule: core.RuleLiveSecretServed, At: f.At, Client: f.Client, Evidence: map[string]any{"file": core.SanitizeUntrustedText(f.Path, 160)}}
		if f.WithName {
			n.Evidence["with_name"] = true
		}
		out = append(out, n)
	}
	for _, c := range assessment.Crowds {
		if !c.Network.IsValid() { // nobody can block clients from everywhere
			out = append(out, crowdNotice(c))
		}
	}
	return out
}

func surgeNotice(s surge) Notice {
	n := Notice{Rule: core.RuleLiveTrafficSurge, Evidence: map[string]any{
		"requests_per_minute": s.Requests, "usual_per_minute": s.Usual, "missing_percent": 100 * s.Missing / s.Requests,
	}}
	if s.Clients == 0 {
		return n
	}
	n.Evidence["clients"] = s.Clients
	n.Evidence["more_clients"] = s.Clients >= maxSurgeClients
	if share := 100 * s.TopRequests / s.Requests; share >= 50 {
		n.Client = s.Top
		n.Evidence["client_percent"] = share
	}
	return n
}

func crowdNotice(c tarpit.Crowd) Notice {
	n := Notice{Rule: core.RuleLiveCrowdClaims, Evidence: map[string]any{"clients": c.Claims, "accepted": c.Accepted}}
	if c.SignIns > c.Claims {
		n = Notice{Rule: core.RuleLiveCrowdSignIns, Evidence: map[string]any{"clients": c.SignIns}}
	}
	n.Evidence["request"] = core.SanitizeUntrustedText(c.Method+" "+tarpit.RedactRecoveryToken(c.Route), 160)
	n.Method, n.Page = c.Method, c.Route
	return n
}
