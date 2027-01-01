package core

import (
	"cmp"
	"encoding/json"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Deed is what a source did, in words that everybody knows.
type Deed string

const (
	DeedGotIn        Deed = "got_in"
	DeedSecretsTaken Deed = "secrets_taken"
	DeedDecoy        Deed = "decoy"
	DeedExploit      Deed = "exploit"
	DeedTurns        Deed = "turns"
	DeedPasswords    Deed = "passwords"
	DeedSecrets      Deed = "secrets"
	DeedProbes       Deed = "probes"
	DeedFlood        Deed = "flood"
)

// Deeds lists them, the worst first.
func Deeds() []Deed {
	return []Deed{DeedGotIn, DeedSecretsTaken, DeedDecoy, DeedExploit, DeedTurns, DeedPasswords, DeedSecrets, DeedProbes, DeedFlood}
}

// Worse reports whether d says more against a source than other does.
func (d Deed) Worse(other Deed) bool {
	i, j := slices.Index(Deeds(), d), slices.Index(Deeds(), other)
	return i >= 0 && (j < 0 || i < j)
}

// Worked reports whether the source got what it was after. Blocking it does not undo that.
func (d Deed) Worked() bool { return d == DeedGotIn || d == DeedSecretsTaken }

// Began returns what a source did before d, if there is no other way to it.
func (d Deed) Began() Deed {
	switch d {
	case DeedGotIn:
		return DeedPasswords
	case DeedSecretsTaken:
		return DeedSecrets
	}
	return ""
}

// String says it of one source and of several alike.
func (d Deed) String() string {
	switch d {
	case DeedGotIn:
		return "attacked, then signed in"
	case DeedSecretsTaken:
		return "took files with passwords"
	case DeedDecoy:
		return "used a decoy"
	case DeedExploit:
		return "sent attack code"
	case DeedTurns:
		return "took turns with many other addresses"
	case DeedPasswords:
		return "tried many passwords"
	case DeedSecrets:
		return "looked for files with passwords"
	case DeedProbes:
		return "looked for weak spots"
	case DeedFlood:
		return "came with a flood of requests"
	}
	return ""
}

const attackPrefix = "atk_"

// AttackID names an attack: what sources do alike on one server.
func AttackID(server string, deed Deed) string {
	if deed == "" {
		return ""
	}
	return attackPrefix + ComputeFingerprint("attack", strings.ToLower(server), string(deed))[:12]
}

// IsAttackID tells the ID of an attack from the one of an action.
func IsAttackID(id string) bool { return strings.HasPrefix(id, attackPrefix) }

var enforcementID = regexp.MustCompile(`^(enf_|` + attackPrefix + `)[0-9a-f]{12}$`)

// IsEnforcementID reports whether id can be the one of an action or of an attack.
func IsEnforcementID(id string) bool { return enforcementID.MatchString(id) }

// WaitingAttack is an attack with requests that one answer decides.
type WaitingAttack struct {
	ID       string
	Server   string
	Deed     Deed
	Requests []EnforcementRecord
}

// WaitingAttacks groups the requests that one answer decides, the worst attack first.
func WaitingAttacks(recs []EnforcementRecord) []WaitingAttack {
	var out []WaitingAttack
	for _, r := range recs {
		if !r.WaitsWithAttack() {
			continue
		}
		i := slices.IndexFunc(out, func(a WaitingAttack) bool { return a.ID == r.Attack() })
		if i < 0 {
			i, out = len(out), append(out, WaitingAttack{ID: r.Attack(), Server: r.AttackOn(), Deed: r.Deed})
		}
		out[i].Requests = append(out[i].Requests, r)
	}
	slices.SortStableFunc(out, func(a, b WaitingAttack) int {
		return cmp.Or(slices.Index(Deeds(), a.Deed)-slices.Index(Deeds(), b.Deed), cmp.Compare(len(b.Requests), len(a.Requests)))
	})
	return out
}

// SubjectsOf lists what actions are about, each once.
func SubjectsOf(recs []EnforcementRecord) []string {
	var out []string
	seen := make(map[string]bool)
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, r := range recs {
		if r.Kind == "block_sources" {
			for _, s := range r.Listed() {
				add(s)
			}
			continue
		}
		add(r.About())
	}
	return out
}

// BlockedBefore counts for every source the blocks that ran out after since. It leaves out those that were not blocked for
// good reason.
func BlockedBefore(recs []EnforcementRecord, since time.Time) map[string]int {
	n, wrong := make(map[string]int), make(map[string]bool)
	for _, r := range recs {
		if r.UpdatedAt.Before(since) || r.Kind != "block_source" && r.Kind != "block_sources" || r.Hold != "" {
			continue
		}
		for _, source := range r.Listed() {
			if r.Wrong() {
				wrong[source] = true
			} else if r.Status == EnforcementExpired {
				n[source]++
			}
		}
	}
	maps.DeleteFunc(n, func(source string, _ int) bool { return wrong[source] })
	return n
}

// RememberBlocks is how long a block counts against a source that comes back.
const RememberBlocks = 30 * 24 * time.Hour

// Listed returns the sources that an action blocks: one, or a list of them.
func (r EnforcementRecord) Listed() []string {
	if r.Kind == "block_source" {
		return []string{r.Subject}
	}
	var c struct {
		List struct {
			Sources map[string]int64 `json:"sources"`
		} `json:"list"`
	}
	if r.Kind != "block_sources" || json.Unmarshal([]byte(r.Candidate), &c) != nil {
		return nil
	}
	return slices.Sorted(maps.Keys(c.List.Sources))
}

// About is what the action is about: its Subject, or the first source of a web firewall rule, whose Subject is a name.
func (r EnforcementRecord) About() string {
	var rule struct {
		Predicate struct {
			SourceIPs   []string `json:"source_ips"`
			SourceCIDRs []string `json:"source_cidrs"`
		} `json:"predicate"`
	}
	if r.Kind != "waf_rule" || json.Unmarshal([]byte(r.Candidate), &rule) != nil {
		return r.Subject
	}
	if p := r.PageRule(); p != nil {
		return p.Page
	}
	for _, s := range slices.Concat(rule.Predicate.SourceIPs, rule.Predicate.SourceCIDRs) {
		if p, err := ParseAddrOrPrefix(s); err == nil {
			return addressOf(p)
		}
	}
	return r.Subject
}

func addressOf(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// AttackStatePrefix begins the keys under which the enforcement state holds the answers.
const AttackStatePrefix = "attack:"

// AttackAnswer is what a person said about all of an attack.
type AttackAnswer struct {
	ID     string `json:"id"`
	Server string `json:"server"`
	Deed   Deed   `json:"deed"`
	// Block lets KYUU block further sources of the attack by itself. Otherwise it goes on listing them, and tells nobody.
	Block   bool      `json:"block"`
	Actor   string    `json:"actor"`
	Channel string    `json:"channel"`
	At      time.Time `json:"at"`
	Until   time.Time `json:"until"`
}
