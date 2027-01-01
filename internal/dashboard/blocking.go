package dashboard

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/wording"
)

// maxListed is how many actions of one kind the console lists. The counts are of all.
const maxListed = 100

// maxShownSources is how many addresses of a list the page gets.
const maxShownSources = 50

// Values of EnforcementActionView.State. An action in any of them is open.
const (
	StateUndoing = "undoing" // it should be gone, and a channel has not confirmed that
	StateTrial   = "trial"   // KYUU looks whether the server and its sites still answer
	StateUnsure  = "unsure"  // a channel has not confirmed that it is in effect
)

// HomeBlocking is the enforcement mode in effect, the most permissive one kyuu.yaml allows, and what came of it.
type HomeBlocking struct {
	Enabled bool   `json:"enabled"`
	Mode    string `json:"mode"`
	Limit   string `json:"limit"`
	Waiting int    `json:"waiting"` // requests that wait for a person
	Active  int    `json:"active"`  // actions that are in effect or can be
	Auto    int    `json:"auto"`    // what KYUU did by itself in the last 30 days
	Wrong   int    `json:"wrong"`   // how much of it was wrong
	Hold    bool   `json:"hold"`    // KYUU blocks an attacker for a short time while it asks
	// HoldFor is how many minutes that is or would be, and HoldChoice whether the page can switch it on.
	HoldFor    int  `json:"hold_for"`
	HoldChoice bool `json:"hold_choice"`

	// Servers are those that KYUU has a write channel to, and Edge is whether it may block at Cloudflare.
	Servers []string `json:"servers"`
	Edge    bool     `json:"edge"`
	// Unable is what KYUU would have done in the last days on a server that it can only look at.
	Unable []EnforcementActionView `json:"unable"`

	Rules   []HomeRules   `json:"rules"`
	Owners  []HomeOwner   `json:"owners"`
	Attacks []HomeAttack  `json:"attacks"` // the worst first
	Allowed []HomeAllowed `json:"allowed"`

	// PFSetup and PFUndo are commands for the terminal. The page shows them where something failed with CodePF.
	PFSetup []string `json:"pf_setup"`
	PFUndo  []string `json:"pf_undo"`
}

// HomeAttack is an attack with requests that one answer decides.
type HomeAttack struct {
	ID       string `json:"id"`
	Host     string `json:"host"`
	Deed     string `json:"deed"`
	Requests int    `json:"requests"`
	Sources  int    `json:"sources"`
	Blocked  string `json:"blocked"` // the Code of what keeps every request from being carried out
	Working  bool   `json:"working"` // it is approved, and not all rules are there yet
	Failure  string `json:"failure"` // why that did not work
	Unsure   bool   `json:"unsure"`  // the log names no server, and this is the first one
}

// HomeAllowed is an attack whose new sources KYUU blocks because a person said so.
type HomeAllowed struct {
	ID    string `json:"id"`
	Host  string `json:"host"`
	Deed  string `json:"deed"`
	Until string `json:"until"`
}

// ActionServer is one of the servers that a question about an address concerns, and what became of the block there.
type ActionServer struct {
	ID      string `json:"id"` // or "edge"
	Edge    bool   `json:"edge,omitempty"`
	Host    bool   `json:"host,omitempty"` // the firewall of the server is among what blocks it
	Status  string `json:"status"`
	State   string `json:"state,omitempty"`
	Failure string `json:"failure,omitempty"`
	Ended   string `json:"ended,omitempty"`
	Blocked string `json:"blocked,omitempty"` // the Code of what keeps KYUU from blocking there
}

// joinActions gives the actions of one question the names of the others. One that waits, one in effect and one that is over
// each stand for those like them. views are those of recs, which come newest first.
func joinActions(recs []core.EnforcementRecord, views []EnforcementActionView, blocked func(core.EnforcementRecord) string) {
	questions := make(map[string][]int)
	for i, r := range recs {
		if r.Joint != "" && !slices.ContainsFunc(questions[r.Question()], func(k int) bool { return recs[k].TargetID == r.TargetID }) {
			questions[r.Question()] = append(questions[r.Question()], i)
		}
	}
	for _, all := range questions {
		if len(all) < 2 {
			continue
		}
		slices.SortFunc(all, func(a, b int) int { // the server with the decoy first
			return cmp.Or(cmp.Compare(btoi(recs[a].TargetID != recs[a].Began), btoi(recs[b].TargetID != recs[b].Began)), cmp.Compare(recs[a].TargetID, recs[b].TargetID))
		})
		servers := make([]ActionServer, len(all))
		var classes [3][]int
		for k, i := range all {
			r, v := recs[i], &views[i]
			servers[k] = ActionServer{ID: v.TargetID, Edge: v.TargetID == "edge" || slices.Contains(r.Channels, "edge"),
				Host: v.TargetID != "edge" && (len(r.Channels) == 0 || slices.Contains(r.Channels, "host")), Status: v.Status, State: v.State, Failure: v.Failure, Ended: v.Ended, Blocked: v.ApproveBlocked}
			class := 2
			switch {
			case r.Status == core.EnforcementPending:
				class = 0
			case r.Open():
				class = 1
			case r.Error == core.NoEnforcementChannel:
				servers[k].Blocked, servers[k].Failure = blocked(r), ""
			}
			classes[class] = append(classes[class], i)
		}
		leads := make([]string, 0, len(classes))
		for _, class := range classes {
			if len(class) == 0 {
				continue
			}
			never := func(i int) int { return btoi(recs[i].Error == core.NoEnforcementChannel) } // what became of the others says more
			lead := slices.MinFunc(class, func(a, b int) int {
				return cmp.Or(cmp.Compare(never(a), never(b)), cmp.Compare(btoi(views[a].ApproveBlocked != ""), btoi(views[b].ApproveBlocked != "")),
					cmp.Compare(btoi(views[a].Attack != ""), btoi(views[b].Attack != "")), // one that waits for a reason of its own
					cmp.Compare(btoi(views[a].State != ""), btoi(views[b].State != "")), cmp.Compare(slices.Index(all, a), slices.Index(all, b)))
			})
			views[lead].Servers = servers
			for _, i := range class {
				if i != lead {
					views[i].With = views[lead].ID
				}
			}
			leads = append(leads, views[lead].ID)
		}
		for _, i := range classes[2] {
			if len(leads) > 1 {
				views[i].Servers, views[i].With = nil, leads[0]
			}
		}
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// questions counts what a person decides one by one.
func questions(recs []core.EnforcementRecord) int {
	seen := make(map[string]bool, len(recs))
	for _, r := range recs {
		seen[r.Question()] = true
	}
	return len(seen)
}

func homeAttack(a core.WaitingAttack, approved bool, actor string, blocked func(core.EnforcementRecord, string) string) HomeAttack {
	out := HomeAttack{ID: a.ID, Host: serverID(a.Server), Deed: string(a.Deed), Requests: questions(a.Requests), Sources: len(core.SubjectsOf(a.Requests))}
	for _, rec := range a.Requests {
		out.Unsure = out.Unsure || rec.UnsureServer()
		if rec.Error != "" {
			out.Failure = failureCode(rec.Error)
		} else if approved {
			out.Working = true
		}
	}
	if blocked == nil {
		return out
	}
	kinds := make(map[string]bool) // what is missing depends on the server and on the kind of action
	for _, rec := range a.Requests {
		if kinds[rec.TargetID+" "+rec.Kind] {
			continue
		}
		kinds[rec.TargetID+" "+rec.Kind] = true
		if out.Blocked = blocked(rec, actor); out.Blocked == "" {
			break
		}
	}
	return out
}

// HomeRules compares the records with the rules on one server.
type HomeRules struct {
	ID     string `json:"id"`
	At     string `json:"at"`    // when the rules were last read, or empty
	Tried  string `json:"tried"` // when KYUU last tried. It changes every minute, so the page writes its times again
	Read   bool   `json:"read"`  // whether that worked
	Ledger int    `json:"ledger"`
	Rules  int    `json:"rules"`
	Differ int    `json:"differ"`
	Why    string `json:"why"`    // why they could not be read or corrected
	Logins string `json:"logins"` // why nobody can say who is logged in there
}

// HomeOwner is an address that is not blocked without a person.
type HomeOwner struct {
	Address string `json:"address"`
	How     string `json:"how"` // core.OwnerByKey and the others
	Account string `json:"account"`
	Server  string `json:"server"`
	Last    string `json:"last"`
}

func homeOwner(o core.Owner) HomeOwner {
	return HomeOwner{
		Address: escapeUntrustedField(o.Address, 64),
		How:     cleanSafeProse(o.How),
		Account: escapeUntrustedField(o.Account, 64),
		Server:  serverID(o.Server),
		Last:    timeOrNone(o.LastSeen),
	}
}

func timeOrNone(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// homeBlocking reads what the running KYUU knows. The mode and the counts of actions are not part of it.
func homeBlocking(snap DefenseRuntimeSnapshot) HomeBlocking {
	out := HomeBlocking{Auto: snap.Auto, Wrong: snap.AutoWrong, Servers: make([]string, 0, len(snap.Hosts)), Unable: []EnforcementActionView{}, Rules: make([]HomeRules, 0, len(snap.Checks)), Owners: []HomeOwner{}, Attacks: []HomeAttack{}, Allowed: []HomeAllowed{},
		PFSetup: append([]string{}, snap.PFSetup...), PFUndo: append([]string{}, snap.PFUndo...)}
	out.Hold, out.HoldChoice, out.HoldFor = snap.Hold != "", snap.HoldChoice, int(core.DefaultEnforcementHold/time.Minute)
	if d, err := core.ParseEnforcementDuration(snap.Hold); err == nil && d > 0 {
		out.HoldFor = int(d / time.Minute)
	}
	for _, id := range snap.Hosts {
		out.Servers = append(out.Servers, serverID(id))
	}
	for _, ck := range snap.Checks {
		out.Rules = append(out.Rules, HomeRules{
			ID: serverID(ck.Server), At: timeOrNone(ck.At), Tried: timeOrNone(ck.Tried), Read: !ck.At.IsZero() && !ck.At.Before(ck.Tried),
			Ledger: ck.Ledger, Rules: ck.Rules, Differ: ck.Differ,
			Why: failureCode(ck.Error), Logins: failureCode(ck.LoginsError),
		})
	}
	for _, a := range snap.Answers {
		if a.Block {
			out.Allowed = append(out.Allowed, HomeAllowed{ID: a.ID, Host: serverID(a.Server), Deed: string(a.Deed), Until: timeOrNone(a.Until)})
		}
	}
	for _, o := range snap.Owners {
		if !o.Removed && o.How != core.OwnerServer { // the servers have a page of their own
			out.Owners = append(out.Owners, homeOwner(o))
		}
	}
	return out
}

// unableFor is how long the console shows an attacker that KYUU could not block.
const unableFor = 7 * 24 * time.Hour

// unableActions returns what KYUU would have done to attackers where nothing could carry it out, the newest first. One
// about a server where KYUU can block by now is over, and one that KYUU would have asked about is no failure.
func (s *Server) unableActions(ctx context.Context, able []string, now time.Time) ([]EnforcementActionView, error) {
	recs, err := s.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Statuses: []core.EnforcementStatus{core.EnforcementDrafted}, Limit: maxListed})
	out, seen := []EnforcementActionView{}, make(map[string]bool)
	for _, r := range recs {
		if r.Error != core.NoEnforcementChannel || r.Deed == "" || r.Verdict != "execute" || now.Sub(r.CreatedAt) > unableFor || seen[r.Key] || slices.Contains(able, serverID(r.TargetID)) {
			continue
		}
		seen[r.Key] = true
		out = append(out, s.buildEnforcementActionView(r, false))
	}
	return out, err
}

// failureCode names the reason in the error of a check or of an action. The page has copy for it.
func failureCode(text string) string {
	switch {
	case text == "":
		return ""
	case strings.Contains(text, "kyuu-target-init.sh --enforce"):
		return CodeOldScript
	case strings.Contains(text, "pf does not read the rules of KYUU"):
		return CodePF
	case strings.Contains(text, "neither nft nor iptables"):
		return CodeNoTool
	case strings.Contains(text, "the journal of sshd"):
		return "journal"
	case strings.Contains(text, "ss shows no connections"):
		return "ss"
	case strings.Contains(text, "the command flock is missing"):
		return "flock"
	case strings.Contains(text, "none of the sources can be blocked"):
		return "sources"
	case strings.Contains(text, "as many rules as its plan allows"):
		return "edge_rules"
	}
	return wording.MissReason(text)
}

// actionState says what is not settled about an action that is open.
func actionState(rec core.EnforcementRecord) string {
	switch {
	case !rec.Open():
		return ""
	case rec.Undo != nil:
		return StateUndoing
	case rec.OnTrial():
		return StateTrial
	case rec.Status == core.EnforcementApplying:
		return StateUnsure
	}
	return ""
}

// listActions returns the actions that wait for a person or are open, at most maxListed of each, together with the
// newest of all, the attacks of all that wait, and how many questions wait and are open. Without the first two a block disappeared
// from the console as soon as enough others came after it.
func (s *Server) listActions(ctx context.Context) (recs []core.EnforcementRecord, attacks []core.WaitingAttack, waiting, open int, err error) {
	recs, err = s.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Limit: maxListed})
	if err != nil {
		return nil, nil, 0, 0, err
	}
	listed := make(map[string]bool, len(recs))
	for _, r := range recs {
		listed[r.ID] = true
	}
	add := func(statuses ...core.EnforcementStatus) ([]core.EnforcementRecord, error) {
		all, err := s.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Statuses: statuses})
		for _, r := range all[:min(len(all), maxListed)] {
			if !listed[r.ID] {
				recs = append(recs, r)
			}
		}
		return all, err
	}
	pending, err := add(core.EnforcementPending)
	if err != nil {
		return nil, nil, 0, 0, err
	}
	inEffect, err := add(core.EnforcementActive, core.EnforcementApplying)
	if err != nil {
		return nil, nil, 0, 0, err
	}
	slices.SortStableFunc(recs, func(a, b core.EnforcementRecord) int {
		return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), strings.Compare(b.ID, a.ID))
	})
	return recs, core.WaitingAttacks(pending), questions(pending), questions(inEffect), nil
}

// answerAttack handles POST /api/v1/enforcement/atk_…/approve and /deny. The answer holds when it returns; the servers get
// their rules after that, and the page hears about it.
func (s *Server) answerAttack(w http.ResponseWriter, r *http.Request, id, verb, actor string) {
	if !core.IsEnforcementID(id) || verb != "approve" && verb != "deny" {
		s.writeJSONError(w, http.StatusNotFound, "Unknown enforcement action")
		return
	}
	if verb == "deny" {
		s.recordConsoleRemoval("dashboard.enforcement.deny", id, actor, nil)
	} else if err := s.recordConsoleLedger("dashboard.enforcement.approve", id, actor, nil); err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
		return
	}
	if err := s.cfg.Console.AnswerAttack(r.Context(), id, verb == "approve", actor); err != nil {
		s.writeCodedError(w, http.StatusBadRequest, err)
		return
	}
	s.writeHomeAfterChange(w, r)
}

// changeOwner adds an address of the owner or removes one: POST /api/v1/enforcement/owners.
func (s *Server) changeOwner(w http.ResponseWriter, r *http.Request, actor string) {
	var body struct {
		Address string `json:"address"`
		Remove  bool   `json:"remove"`
	}
	if err := decodeOptionalJSONBody(w, r, &body); err != nil {
		s.writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	address, action := strings.TrimSpace(body.Address), "add"
	if body.Remove {
		action = "remove"
	}
	if address == "" {
		s.writeCodedError(w, http.StatusBadRequest, &CodedError{Code: CodeNotAddress, Err: errors.New("an address is required")})
		return
	}
	if err := s.recordConsoleLedger("dashboard.enforcement.owners", address, actor, map[string]string{"action": action}); err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
		return
	}
	if err := s.cfg.Console.ChangeOwner(r.Context(), address, !body.Remove, actor); err != nil {
		s.writeCodedError(w, http.StatusBadRequest, err)
		return
	}
	s.writeHomeAfterChange(w, r)
}
