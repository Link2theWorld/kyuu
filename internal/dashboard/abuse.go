package dashboard

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/abuse"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/wording"
)

const (
	// maxHomeReports is how many reports of a kind the page lists: those that wait, and those that are over.
	maxHomeReports = 50
	// maxReportSources is how many addresses of one letter the page shows.
	maxReportSources = 25
	// unsureAfter is when a letter on its way counts as one of which nobody knows whether it arrived.
	unsureAfter = 15 * time.Minute
)

// Values of AbuseState.Working and Failed.
const (
	AbusePreparing = "prepare"
	AbuseSends     = "send"
)

// Steps of AbusePreparing, in order.
const (
	AbuseStepRead   = "read"   // reading logs and records
	AbuseStepPick   = "pick"   // picking addresses and masking lines
	AbuseStepLookup = "lookup" // finding the network of each address
	AbuseStepWrite  = "write"  // writing the letters
)

// reportUnsure is the status of a letter that left while the connection broke. The others are those of core.
const reportUnsure = "unsure"

// AbusePrepareRequest selects what to prepare: a time period or one recorded event.
// It never accepts addresses from the browser.
type AbusePrepareRequest struct {
	From  string `json:"from,omitempty"`
	To    string `json:"to,omitempty"`
	Event string `json:"event,omitempty"`
}

// AbuseMailRequest configures how letters leave. Password and Passphrase live only in memory and the vault.
type AbuseMailRequest struct {
	Name         string `json:"name"`
	From         string `json:"from"`
	Method       string `json:"method"`                  // "smtp" or "direct"
	SMTP         string `json:"smtp,omitempty"`          // host:port
	User         string `json:"user,omitempty"`          // optional sign-in name for smtp
	Password     string `json:"password,omitempty"`      // vault only
	Helo         string `json:"helo,omitempty"`          // name of this computer for direct
	DKIMSelector string `json:"dkim_selector,omitempty"` // default "kyuu"
	Passphrase   string `json:"passphrase,omitempty"`    // vault passphrase when needed
	Lang         string `json:"lang,omitempty"`          // language of the page, for the test letter
}

// AbuseMailCheck is one part of a mail setup test.
type AbuseMailCheck struct {
	Part   string    `json:"part"`
	OK     bool      `json:"ok"`
	Detail string    `json:"detail,omitempty"`
	Record [2]string `json:"record,omitzero"`
}

// AbuseMailTestResult is the answer to POST /api/v1/abuse/mail/test. It never carries a secret.
type AbuseMailTestResult struct {
	Ready          bool             `json:"ready"`
	SMTP           string           `json:"smtp,omitempty"`
	AppPasswordURL string           `json:"app_password_url,omitempty"`
	Unsupported    bool             `json:"unsupported,omitempty"`
	NeedSMTP       bool             `json:"need_smtp,omitempty"`
	Port25Blocked  bool             `json:"port25_blocked,omitempty"`
	Checks         []AbuseMailCheck `json:"checks,omitempty"`
}

// AbuseDesk prepares and sends reports to the networks that attackers come from.
type AbuseDesk interface {
	State() AbuseState
	// Prepare and Send return at once. State says when the work is over.
	Prepare(ctx context.Context, req AbusePrepareRequest) error
	Send(ctx context.Context, ids []int64, actor string) error
	// Mark records that a person reported the attackers in another way, or drops the report.
	Mark(ctx context.Context, id int64, drop bool) error
	Letter(core.AbuseReport) (string, error)
	// TestMail checks mail settings without sending a letter. For direct mail it also creates the DKIM key if needed.
	TestMail(ctx context.Context, req AbuseMailRequest) (AbuseMailTestResult, error)
	// SendTestLetter sends one letter with these settings to the sender's own address.
	SendTestLetter(ctx context.Context, req AbuseMailRequest) error
	// SaveMail writes only the abuse section of kyuu.yaml and stores secrets in the vault.
	SaveMail(ctx context.Context, req AbuseMailRequest) error
}

// AbuseState is what KYUU does about reports now, and what it needs.
type AbuseState struct {
	Working      string // what KYUU does right now
	Step         string // real step of prepare: read, pick, lookup, write
	Failed       string // what it stopped with an error
	Logs         bool   // whether there are logs to read
	HasRecords   bool   // whether KYUU has decoy or attack records
	Missing      []string
	Name         string
	From         string
	Method       string
	SMTP         string
	User         string
	Helo         string
	DKIMSelector string
	HasPassword  bool
	Passphrase   string    // "new", "old", or "" for the vault
	Looked       time.Time // when it last looked for attackers, and what came of that
	PeriodFrom   time.Time
	PeriodTo     time.Time
	LogFrom      time.Time // oldest log line when the requested period began before it
	Prepared     []int64   // report IDs from the last prepare
	LeftOut      []HomeLeftOut
	Unread       []core.SourceFailure
}

// HomeAbuse is what the page says about reports.
type HomeAbuse struct {
	Working      string   `json:"working"`
	Step         string   `json:"step,omitempty"`
	Failed       string   `json:"failed"`
	Logs         bool     `json:"logs"`
	HasRecords   bool     `json:"has_records"`
	Missing      []string `json:"missing"` // settings without which no letter can leave
	Name         string   `json:"name"`    // who signs
	From         string   `json:"from"`
	Method       string   `json:"method,omitempty"`
	SMTP         string   `json:"smtp,omitempty"`
	User         string   `json:"user,omitempty"`
	Helo         string   `json:"helo,omitempty"`
	DKIMSelector string   `json:"dkim_selector,omitempty"`
	HasPassword  bool     `json:"has_password,omitempty"`
	Passphrase   string   `json:"passphrase,omitempty"`

	Looked     string        `json:"looked"`
	PeriodFrom string        `json:"period_from,omitempty"`
	PeriodTo   string        `json:"period_to,omitempty"`
	LogFrom    string        `json:"log_from,omitempty"`
	Prepared   []int64       `json:"prepared"`
	LeftOut    []HomeLeftOut `json:"left_out"`
	Unread     []HomeMiss    `json:"unread"`

	Waiting  int          `json:"waiting"`
	Reported int          `json:"reported"`
	Reports  []HomeReport `json:"reports"` // some of each, the newest first

	Commands  HomeAbuseCommands         `json:"commands"`
	Providers map[string]abuse.Provider `json:"providers,omitempty"`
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
	Sources   []string `json:"sources,omitempty"`
	Attacks   []string `json:"attacks"`
	Lines     int      `json:"lines"`
	Last      string   `json:"last"`
	Sent      string   `json:"sent"`
	Answer    string   `json:"answer,omitempty"` // of the mail server, or why the letter did not leave
}

func (s *Server) homeAbuseFrom(reports []core.AbuseReport) *HomeAbuse {
	if s.cfg.Abuse == nil {
		return nil
	}
	state := s.cfg.Abuse.State()
	prepared := make([]int64, len(state.Prepared))
	copy(prepared, state.Prepared)
	out := &HomeAbuse{
		Working: state.Working, Step: state.Step, Failed: state.Failed,
		Logs: state.Logs, HasRecords: state.HasRecords, Missing: append([]string{}, state.Missing...),
		Name: escapeUntrustedField(state.Name, 80), From: escapeUntrustedField(state.From, 254),
		Method: cleanSafeProse(state.Method), SMTP: escapeUntrustedField(state.SMTP, 255),
		User: escapeUntrustedField(state.User, 254), Helo: escapeUntrustedField(state.Helo, 253),
		DKIMSelector: escapeUntrustedField(state.DKIMSelector, 63), HasPassword: state.HasPassword,
		Passphrase: cleanSafeProse(state.Passphrase),
		Looked:     timestampOrNone(state.Looked), PeriodFrom: timestampOrNone(state.PeriodFrom),
		PeriodTo: timestampOrNone(state.PeriodTo), LogFrom: timestampOrNone(state.LogFrom),
		Prepared: prepared, LeftOut: []HomeLeftOut{},
		Unread: []HomeMiss{}, Reports: []HomeReport{},
		Commands: HomeAbuseCommands{
			Prepare: s.command("abuse", "prepare"), Password: s.command("vault", "set", "mail_password"), Check: s.command("abuse", "check"),
		},
		Providers: abuse.KnownProviders(),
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
	return out
}

func (s *Server) homeReport(r core.AbuseReport) HomeReport {
	out := HomeReport{
		ID: r.ID, Status: string(r.Status), Network: escapeUntrustedField(r.Network, 80), To: append([]string{}, r.To...), Form: r.Form,
		Addresses: len(r.Sources), Sources: make([]string, 0, min(len(r.Sources), maxReportSources)),
		Attacks: []string{}, Sent: timestampOrNone(r.SentAt), Answer: escapeUntrustedField(r.Answer, 240),
	}
	if r.Status == core.AbuseSending && (r.Answer != "" || s.now().Sub(r.SentAt) > unsureAfter) {
		out.Status = reportUnsure
	}
	most := 0
	var last time.Time
	for _, src := range r.Sources {
		if len(out.Sources) < maxReportSources {
			out.Sources = append(out.Sources, escapeUntrustedField(src.Address, 64))
		}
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

// handleAPIAbuse serves GET /api/v1/abuse/{id}, POST /api/v1/abuse/prepare, /send, /{id}/done, /{id}/drop,
// /mail/test, /mail/letter and /mail/save.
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
	actor := requestAuditActor(r)
	if what == "mail" && (verb == "test" || verb == "save" || verb == "letter") {
		s.handleAPIAbuseMail(w, r, verb, actor)
		return
	}
	if what == "prepare" && verb == "" {
		var req AbusePrepareRequest
		if err := decodeOptionalJSONBody(w, r, &req); err != nil {
			s.writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		target := firstNonEmpty(escapeUntrustedField(req.Event, 80), "period")
		detail := map[string]string{}
		if req.Event != "" {
			detail["event"] = escapeUntrustedField(req.Event, 80)
		} else {
			if req.From != "" {
				detail["from"] = escapeUntrustedField(req.From, 40)
			}
			if req.To != "" {
				detail["to"] = escapeUntrustedField(req.To, 40)
			}
		}
		if err := s.recordConsoleLedger("dashboard.abuse.prepare", target, actor, detail); err != nil {
			s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
			return
		}
		if err := s.cfg.Abuse.Prepare(r.Context(), req); err != nil {
			s.writeCodedError(w, abuseErrorStatus(err), err)
			return
		}
		s.writeHomeAfterChange(w, r)
		return
	}
	var body struct {
		IDs []int64 `json:"ids"`
	}
	if err := decodeOptionalJSONBody(w, r, &body); err != nil {
		s.writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	var work func() error
	target := what
	switch id, err := strconv.ParseInt(what, 10, 64); {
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
		s.writeCodedError(w, abuseErrorStatus(err), err)
		return
	}
	s.writeHomeAfterChange(w, r)
}

func (s *Server) handleAPIAbuseMail(w http.ResponseWriter, r *http.Request, verb, actor string) {
	var req AbuseMailRequest
	if err := decodeOptionalJSONBody(w, r, &req); err != nil {
		s.writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Never record Password or Passphrase in the audit ledger.
	target := firstNonEmpty(escapeUntrustedField(req.From, 254), "mail")
	detail := map[string]string{"method": cleanSafeProse(req.Method)}
	if err := s.recordConsoleLedger("dashboard.abuse.mail_"+verb, target, actor, detail); err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
		return
	}
	if verb == "test" {
		res, err := s.cfg.Abuse.TestMail(r.Context(), req)
		if err != nil {
			s.writeCodedError(w, abuseErrorStatus(err), err)
			return
		}
		s.writeJSON(w, http.StatusOK, res)
		return
	}
	if verb == "letter" {
		if err := s.cfg.Abuse.SendTestLetter(r.Context(), req); err != nil {
			s.writeCodedError(w, abuseErrorStatus(err), err)
			return
		}
		s.writeJSON(w, http.StatusOK, map[string]bool{"sent": true})
		return
	}
	if err := s.cfg.Abuse.SaveMail(r.Context(), req); err != nil {
		s.writeCodedError(w, abuseErrorStatus(err), err)
		return
	}
	s.writeHomeAfterChange(w, r)
}

func abuseErrorStatus(err error) int {
	switch errorCode(err) {
	case CodeBusy, CodeHandled:
		return http.StatusConflict
	default:
		return http.StatusBadRequest
	}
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
