package dashboard

import (
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/identity"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// TrustDesk keeps the SSH keys whose owner is known, in the trust section of kyuu.yaml.
type TrustDesk interface {
	TrustedKeys() []string // their fingerprints
	TrustKey(fingerprint string) error
}

// HomeKey is an SSH key without a known owner that opens accounts of the server of an alert.
type HomeKey struct {
	Fingerprint string       `json:"fp"`
	Comment     string       `json:"comment,omitempty"`
	Accounts    []HomeAccess `json:"accounts"`
}

// HomeAccess is an account that a key opens. An alert about all keys of a server comes with the steps that take this key
// away from this account.
type HomeAccess struct {
	User     string          `json:"u"`
	Before   []core.PlanNote `json:"before,omitempty"`
	Commands []string        `json:"cmd,omitempty"`
	Confirm  []string        `json:"confirm,omitempty"`
	After    []core.PlanNote `json:"after,omitempty"`
	Undo     []string        `json:"undo,omitempty"`
}

// keyQuestions finds out which keys an alert asks about. Without a desk that takes the answer, none asks anything.
type keyQuestions struct {
	s       *Server
	facts   []core.Fact
	hosts   map[string]*remediation.Host // nil before the first question
	trusted []string                     // since the audit too
}

func (s *Server) keyQuestions(facts []core.Fact) *keyQuestions {
	if s.cfg.Trust == nil || !s.chatEnabled() {
		return nil
	}
	return &keyQuestions{s: s, facts: facts}
}

// of returns the keys that f asks about, and f without the keys that somebody claimed since the audit. ok is false when
// nothing is left of it.
func (q *keyQuestions) of(f core.Finding) (_ core.Finding, keys []HomeKey, ok bool) {
	if q == nil {
		return f, nil, true
	}
	all := false // the keys of the server, not of one account
	var asked, users []string
	switch f.RuleID {
	case identity.RuleNoTrustBaseline:
		all, asked, users = true, evidenceList(f, "unverified_fingerprints"), evidenceList(f, "users")
	case identity.RuleOrphanSSHKey, identity.RuleOrphanSSHKeyPrivileged:
		if asked = evidenceList(f, "all_key_fingerprints"); len(asked) == 0 {
			asked = evidenceList(f, "key_fingerprint")
		}
		users = []string{f.Asset.Name}
	}
	if len(asked) == 0 {
		return f, nil, true
	}
	if q.hosts == nil {
		q.hosts, q.trusted = remediation.Hosts(q.facts), q.s.cfg.Trust.TrustedKeys()
	}
	h := q.hosts[f.Asset.Host]
	if h == nil {
		return f, nil, true
	}
	open := slices.DeleteFunc(slices.Clone(asked), func(fp string) bool { return slices.Contains(q.trusted, fp) })
	if len(open) == 0 {
		return f, nil, false
	}
	if !all && len(open) < len(asked) {
		// Its steps would take the claimed key away as well.
		h.UnknownKeys = slices.DeleteFunc(evidenceList(f, "unknown_fingerprints"), func(fp string) bool { return slices.Contains(q.trusted, fp) })
		f = withKeys(f, h, open)
	}
	slices.Sort(open)
	for _, fingerprint := range slices.Compact(open) {
		key := HomeKey{Fingerprint: cleanSafeProse(fingerprint), Accounts: []HomeAccess{}}
		for _, a := range h.Accounts {
			i := slices.IndexFunc(a.Keys, func(k remediation.HostKey) bool { return k.Fingerprint == fingerprint })
			if i < 0 || !slices.Contains(users, a.Name) {
				continue
			}
			key.Comment = firstNonEmpty(key.Comment, escapeUntrustedField(a.Keys[i].Comment, 64))
			access := HomeAccess{User: escapeUntrustedField(a.Name, 64)}
			if all {
				q.fill(&access, h, a.Name, fingerprint)
			}
			key.Accounts = append(key.Accounts, access)
		}
		keys = append(keys, key)
	}
	return f, keys, true
}

// fill adds what the rule for an unknown key says about it. The person has just said that the key is not theirs, so the
// notes that ask for this are left out.
func (q *keyQuestions) fill(out *HomeAccess, h *remediation.Host, user, fingerprint string) {
	f := core.Finding{RuleID: identity.RuleOrphanSSHKey, Asset: core.Asset{Host: h.ID, Name: user}}
	f.SetEvidence(map[string]any{"username": user})
	v := q.s.buildFindingView(withKeys(f, h, []string{fingerprint}))
	out.Before = slices.DeleteFunc(v.Before, func(n core.PlanNote) bool { return n.Code == "own_keys" || n.Code == "known_key" })
	out.Commands, out.Confirm, out.After, out.Undo = v.Commands, v.Confirm, v.After, v.Undo
}

// withKeys returns the finding about unknown keys of an account with these keys only, and its steps.
func withKeys(f core.Finding, h *remediation.Host, keys []string) core.Finding {
	evidence := maps.Clone(f.Evidence)
	evidence["key_fingerprint"], evidence["all_key_fingerprints"], evidence["orphan_key_count"] = keys[0], keys, len(keys)
	f.Evidence = evidence
	f.Remediation = remediation.Plan(h, f)
	return f
}

// evidenceList reads a list of the evidence, or a single text as a list of one.
func evidenceList(f core.Finding, name string) []string {
	switch v := f.Evidence[name].(type) {
	case string:
		if v != "" {
			return []string{v}
		}
	case []string:
		return slices.Clone(v)
	case []any:
		var out []string
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// handleAPITrust notes that a login key belongs to the person: POST /api/v1/trust. It takes only a key that an audit found.
func (s *Server) handleAPITrust(w http.ResponseWriter, r *http.Request) {
	if !s.allowMutation(w, r) {
		return
	}
	if s.cfg.Trust == nil {
		s.writeJSONError(w, http.StatusConflict, "This KYUU has no trusted keys to change")
		return
	}
	var body struct {
		Fingerprint string `json:"fingerprint"`
	}
	if err := decodeOptionalJSONBody(w, r, &body); err != nil {
		s.writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	fingerprint := strings.TrimSpace(body.Fingerprint)
	facts, err := s.cfg.Store.ListFacts(r.Context(), "", "host.authorized_key")
	if err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, s.bundle.msg(KeyErrorLoadFailed))
		return
	}
	found := slices.ContainsFunc(facts, func(f core.Fact) bool { return f.Data["fingerprint"] == fingerprint })
	if !found || !remediation.IsKeyFingerprint(fingerprint) {
		s.writeCodedError(w, http.StatusBadRequest, errors.New("no audit found a key with this fingerprint"))
		return
	}
	if err := s.recordConsoleLedger("dashboard.trust.key", fingerprint, requestAuditActor(r), nil); err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
		return
	}
	if err := s.cfg.Trust.TrustKey(fingerprint); err != nil {
		s.writeCodedError(w, http.StatusBadRequest, err)
		return
	}
	s.writeHomeAfterChange(w, r)
}
