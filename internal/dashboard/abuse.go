package dashboard

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/wording"
)

const (
	// maxHomeReports is how many reports of a kind the page lists: those that wait, and those that are over.
	maxHomeReports = 50
	// unsureAfter is when a letter on its way counts as one of which nobody knows whether it arrived.
	unsureAfter = 15 * time.Minute
)

// Values of AbuseState.Working and Failed.
const (
	AbusePreparing = "prepare"
	AbuseSends     = "send"
)

// reportUnsure is the status of a letter that left while the connection broke. The others are those of core.
const reportUnsure = "unsure"

// AbuseDesk prepares and sends reports to the networks that attackers come from.
type AbuseDesk interface {
	State() AbuseState
	// Prepare and Send return at once. State says when the work is over.
	Prepare() error
	Send(ctx context.Context, ids []int64, actor string) error
	// Mark records that a person reported the attackers in another way, or drops the report.
	Mark(ctx context.Context, id int64, drop bool) error
	Letter(core.AbuseReport) (string, error)
}

// AbuseState is what KYUU does about reports now, and what it needs.
type AbuseState struct {
	Working string // what KYUU does right now
	Failed  string // what it stopped with an error
	Logs    bool   // whether there are logs to read
	Missing []string
	Name    string
	From    string
	Looked  time.Time // when it last looked for attackers, and what came of that
	LeftOut []HomeLeftOut
	Unread  []core.SourceFailure
}

// HomeAbuse is what the page says about reports.
type HomeAbuse struct {
	Working string   `json:"working"`
	Failed  string   `json:"failed"`
	Logs    bool     `json:"logs"`
	Missing []string `json:"missing"` // settings without which no letter can leave
	Name    string   `json:"name"`    // who signs
	From    string   `json:"from"`

	Looked  string        `json:"looked"`
	LeftOut []HomeLeftOut `json:"left_out"`
	Unread  []HomeMiss    `json:"unread"`

	Waiting  int          `json:"waiting"`
	Reported int          `json:"reported"`
	Reports  []HomeReport `json:"reports"` // some of each, the newest first

	Commands HomeAbuseCommands `json:"commands"`
}

// HomeAbuseCommands are for a terminal, like those of HomeCommands.
type HomeAbuseCommands struct {
	Prepare  string `json:"prepare"`
	Password string `json:"password"`
	Check    string `json:"check"`
}

// HomeLeftOut is an address that attacked and is in no report. The page has copy for Why.
type HomeLeftOut struct {
	Address string `json:"address"`
	Why     string `json:"why"`
}

// HomeReport is a letter to one network. Address did most of what it is about.
type HomeReport struct {
	ID        int64    `json:"id"`
	Status    string   `json:"status"`
	Network   string   `json:"network"`
	To        []string `json:"to"`
	Form      string   `json:"form,omitempty"` // the network takes reports there instead of by mail
	Address   string   `json:"address"`
	Addresses int      `json:"addresses"`
	Attacks   []string `json:"attacks"`
	Lines     int      `json:"lines"`
	Last      string   `json:"last"`
	Sent      string   `json:"sent"`
	Answer    string   `json:"answer,omitempty"` // of the mail server, or why the letter did not leave
}

func (s *Server) homeAbuse(ctx context.Context) (*HomeAbuse, error) {
	if s.cfg.Abuse == nil {
		return nil, nil
	}
	state := s.cfg.Abuse.State()
	reports, err := s.cfg.Store.ListAbuseReports(ctx)
	if err != nil {
		return nil, err
	}
	out := &HomeAbuse{
		Working: state.Working, Failed: state.Failed, Logs: state.Logs, Missing: append([]string{}, state.Missing...),
		Name: escapeUntrustedField(state.Name, 80), From: escapeUntrustedField(state.From, 254),
		Looked: timestampOrNone(state.Looked), LeftOut: []HomeLeftOut{}, Unread: []HomeMiss{}, Reports: []HomeReport{},
		Commands: HomeAbuseCommands{
			Prepare: s.command("abuse", "prepare"), Password: s.command("vault", "set", "mail_password"), Check: s.command("abuse", "check"),
		},
	}
	for _, l := range state.LeftOut {
		out.LeftOut = append(out.LeftOut, HomeLeftOut{escapeUntrustedField(l.Address, 64), cleanSafeProse(l.Why)})
	}
	for _, f := range state.Unread {
		out.Unread = append(out.Unread, HomeMiss{Kind: f.Kind, ID: escapeUntrustedField(f.ID, 160), Why: wording.MissReason(f.Error)})
	}
	over := 0
	for _, r := range reports {
		waits := r.Status == core.AbuseReady || r.Status == core.AbuseRefused
		if waits {
			out.Waiting++
		} else {
			over++
		}
		if waits && out.Waiting <= maxHomeReports || !waits && over <= maxHomeReports {
			out.Reports = append(out.Reports, s.homeReport(r))
		}
	}
	out.Reported = over
	return out, nil
}

func (s *Server) homeReport(r core.AbuseReport) HomeReport {
	out := HomeReport{
		ID: r.ID, Status: string(r.Status), Network: escapeUntrustedField(r.Network, 80), To: append([]string{}, r.To...), Form: r.Form,
		Addresses: len(r.Sources), Attacks: []string{}, Sent: timestampOrNone(r.SentAt), Answer: escapeUntrustedField(r.Answer, 240),
	}
	if r.Status == core.AbuseSending && (r.Answer != "" || s.now().Sub(r.SentAt) > unsureAfter) {
		out.Status = reportUnsure
	}
	most := 0
	var last time.Time
	for _, src := range r.Sources {
		if src.Count > most {
			most, out.Address = src.Count, src.Address
		}
		if src.Last.After(last) {
			last = src.Last
		}
		out.Lines += src.Count
		for _, a := range src.Attacks {
			if !slices.Contains(out.Attacks, a) {
				out.Attacks = append(out.Attacks, a)
			}
		}
	}
	out.Last = timestampOrNone(last)
	return out
}

func timestampOrNone(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// handleAPIAbuse serves GET /api/v1/abuse/{id}, which has the letter, and POST /api/v1/abuse/prepare, /send, /{id}/done and
// /{id}/drop, which answer with the home data.
func (s *Server) handleAPIAbuse(w http.ResponseWriter, r *http.Request) {
	what, verb, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/api/v1/abuse/"), "/")
	if s.cfg.Abuse == nil {
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	if r.Method != http.MethodPost {
		s.writeLetter(w, r, what)
		return
	}
	if !s.allowMutation(w, r) {
		return
	}
	var body struct {
		IDs []int64 `json:"ids"`
	}
	if err := decodeOptionalJSONBody(w, r, &body); err != nil {
		s.writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	actor := requestAuditActor(r)
	var work func() error
	target := what
	switch id, err := strconv.ParseInt(what, 10, 64); {
	case what == "prepare" && verb == "":
		work = s.cfg.Abuse.Prepare
	case what == "send" && verb == "" && len(body.IDs) > 0:
		ids := make([]string, len(body.IDs))
		for i, id := range body.IDs {
			ids[i] = strconv.FormatInt(id, 10)
		}
		target = strings.Join(ids, ",")
		work = func() error { return s.cfg.Abuse.Send(r.Context(), body.IDs, actor) }
	case err == nil && (verb == "done" || verb == "drop"):
		work = func() error { return s.cfg.Abuse.Mark(r.Context(), id, verb == "drop") }
		what = verb
	default:
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	if err := s.recordConsoleLedger("dashboard.abuse."+what, target, actor, nil); err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
		return
	}
	if err := work(); err != nil {
		status := http.StatusBadRequest
		if errorCode(err) != "" {
			status = http.StatusConflict
		}
		s.writeCodedError(w, status, err)
		return
	}
	s.writeHomeAfterChange(w, r)
}

func (s *Server) writeLetter(w http.ResponseWriter, r *http.Request, number string) {
	reports, err := s.cfg.Store.ListAbuseReports(r.Context())
	if err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, s.bundle.msg(KeyErrorLoadFailed))
		return
	}
	i := slices.IndexFunc(reports, func(rep core.AbuseReport) bool { return strconv.FormatInt(rep.ID, 10) == number })
	if i < 0 {
		s.writeCodedError(w, http.StatusNotFound, &CodedError{Code: CodeHandled, Err: errors.New("there is no such report")})
		return
	}
	text, err := s.cfg.Abuse.Letter(reports[i])
	if err != nil {
		s.writeCodedError(w, http.StatusInternalServerError, err)
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]string{"text": text, "file": reports[i].Letter})
}
