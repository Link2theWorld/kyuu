package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// abuseService is what `kyuu serve` does about reports. It prepares them when a person asks on the page, and once a day with
// abuse.daily. It sends only what a person chose on the page.
type abuseService struct {
	ctx    context.Context
	stop   context.CancelFunc
	g      GlobalOptions
	store  *store.Store
	opts   AbuseOptions // with the logs of the command line
	writer func() AbuseWriter
	say    func(string)
	news   func() // the page draws its data again
	wg     sync.WaitGroup

	key *vaultKey

	mu       sync.Mutex
	cfg      *core.Config
	read     fileVersion // of the file that cfg is from
	state    dashboard.AbuseState
	letterAt time.Time // last test letter from the page, for the one-a-minute limit
}

func newAbuseService(ctx context.Context, g GlobalOptions, cfg *core.Config, st *store.Store, opts AbuseOptions, say func(string), news func()) *abuseService {
	key := &vaultKey{g: g}
	g.NonInteractive = true // nobody may look at the terminal
	ctx, stop := context.WithCancel(ctx)
	s := &abuseService{ctx: ctx, stop: stop, g: g, key: key, store: st, opts: opts, say: say, news: news, cfg: cfg, read: versionOf(g.configFile())}
	s.wg.Go(s.daily)
	return s
}

// Close stops what is being done. A letter that has not left goes back to those that wait.
func (s *abuseService) Close() {
	s.stop()
	s.wg.Wait()
}

// desk returns a desk with the settings and the logs that kyuu.yaml names now.
func (s *abuseService) desk() (*abuseDesk, AbuseOptions) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now := versionOf(s.g.configFile()); now != s.read {
		s.read = now
		if cfg, err := loadOptionalConfig(s.g); err == nil {
			cfg.Storage = s.cfg.Storage // the store is open
			s.cfg = cfg
		}
	}
	g := s.g
	g.Passphrase = firstNonEmpty(s.key.known(), g.Passphrase)
	opts := s.opts
	opts.AccessLogs = mergeNonEmptyPaths(opts.AccessLogs, s.cfg.AutoDefense.AccessLogPaths)
	opts.SSHLogs = mergeNonEmptyPaths(opts.SSHLogs, s.cfg.AutoDefense.SSHLogPaths)
	return &abuseDesk{g, s.cfg, s.store}, opts
}

// start has work done, unless something is being done already. It returns at once, and calls each of then when it can
// take more work.
func (s *abuseService) start(what, initialStep string, work func() error, then ...func()) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.Working != "" {
		return &dashboard.CodedError{Code: dashboard.CodeBusy, Err: errors.New("app: KYUU is still working on the reports")}
	}
	s.state.Working, s.state.Step, s.state.Failed = what, initialStep, ""
	if what == dashboard.AbusePreparing {
		s.state.Prepared = nil
		s.state.LogFrom = time.Time{}
	}
	s.wg.Go(func() {
		err := work()
		s.mu.Lock()
		s.state.Working, s.state.Step = "", ""
		if err != nil {
			s.state.Failed = what
		}
		s.mu.Unlock()
		for _, f := range then {
			f()
		}
		if err != nil && s.ctx.Err() == nil {
			s.say(" KYUU abuse · error · " + core.SanitizeUntrustedText(err.Error(), 240))
		}
		s.news()
	})
	return nil
}

// prepareNow prepares reports for an agent, which waits for the result. The page shows them like those a person asked for.
func (s *abuseService) prepareNow(ctx context.Context, req dashboard.AbusePrepareRequest) (*AbusePrepared, error) {
	d, _ := s.desk()
	opts, err := d.resolvePrepareRequest(ctx, req)
	if err != nil {
		return nil, err
	}
	var out *AbusePrepared
	var failed error
	done := make(chan struct{})
	if err := s.start(dashboard.AbusePreparing, dashboard.AbuseStepRead, func() error {
		out, failed = s.prepare(ctx, opts)
		return failed
	}, func() { close(done) }); err != nil {
		return nil, err
	}
	s.news()
	select {
	case <-done:
		return out, failed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *abuseService) setStep(step string) {
	s.mu.Lock()
	changed := s.state.Step != step
	s.state.Step = step
	s.mu.Unlock()
	if changed {
		s.news()
	}
}

// State implements dashboard.AbuseDesk.
func (s *abuseService) State() dashboard.AbuseState {
	d, opts := s.desk()
	hasRecords := d.hasRecords(s.ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.state
	out.Logs = len(opts.AccessLogs)+len(opts.SSHLogs) > 0
	out.HasRecords = hasRecords
	c := d.cfg.Abuse
	out.Missing, out.Name, out.From = c.Missing(), c.Name, c.From
	out.Method = c.EffectiveMethod()
	out.SMTP, out.User = c.SMTP, c.User
	out.Helo = cmp.Or(c.Helo, defaultAbuseHelo())
	out.DKIMSelector = cmp.Or(c.DKIMSelector, abuseSelector)
	out.HasPassword = c.PasswordVaultRef != ""
	out.Passphrase = s.key.asks(d.cfg.Storage.VaultPath)
	return out
}

// Prepare implements dashboard.AbuseDesk.
func (s *abuseService) Prepare(ctx context.Context, req dashboard.AbusePrepareRequest) error {
	d, _ := s.desk()
	reqOpts, err := d.resolvePrepareRequest(ctx, req)
	if err != nil {
		return err
	}
	return s.start(dashboard.AbusePreparing, dashboard.AbuseStepRead, func() error {
		_, err := s.prepare(s.ctx, reqOpts)
		return err
	})
}

func (s *abuseService) prepare(ctx context.Context, reqOpts AbuseOptions) (*AbusePrepared, error) {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	defer context.AfterFunc(s.ctx, stop)()
	d, opts := s.desk()
	opts.From = reqOpts.From
	opts.Until = reqOpts.Until
	opts.Event = reqOpts.Event
	opts.Addresses = reqOpts.Addresses
	opts.OnStep = s.setStep
	if opts.Writer == nil && s.writer != nil {
		opts.Writer = s.writer()
	}
	out, err := d.prepare(ctx, opts)
	if out == nil {
		return nil, err
	}
	ids := make([]int64, 0, len(out.Reports))
	for _, r := range out.Reports {
		ids = append(ids, r.ID)
	}
	s.mu.Lock()
	s.state.Looked = s.g.nowUTC()
	s.state.PeriodFrom, s.state.PeriodTo, s.state.LogFrom = out.PeriodFrom, out.PeriodTo, out.LogFrom
	s.state.Prepared = ids
	s.state.LeftOut, s.state.Unread = nil, out.FailedSources
	for _, l := range out.LeftOut {
		s.state.LeftOut = append(s.state.LeftOut, dashboard.HomeLeftOut{Address: l.Address, Why: l.Why})
	}
	s.mu.Unlock()
	var partial *PartialAuditError
	if errors.As(err, &partial) { // the page names the logs
		for _, f := range out.FailedSources {
			s.say(serveSourceFailedLine(f))
		}
		err = nil
	}
	return out, err
}

// Send implements dashboard.AbuseDesk.
func (s *abuseService) Send(ctx context.Context, ids []int64, actor string) error {
	d, opts := s.desk()
	waiting, err := s.store.ListAbuseReports(ctx, core.AbuseReady, core.AbuseRefused)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if !slices.ContainsFunc(waiting, func(r core.AbuseReport) bool { return r.ID == id }) {
			return &dashboard.CodedError{Code: dashboard.CodeHandled, Err: fmt.Errorf("app: there is no report %d that waits", id)}
		}
	}
	reports, mails, err := d.letters(ctx, AbuseOptions{IDs: ids})
	if err != nil {
		return err
	}
	return s.start(dashboard.AbuseSends, "", func() error {
		vault, err := openExistingVault(d.g, d.cfg)
		if err != nil {
			return err
		}
		m, err := d.mailer(opts, vault)
		if err != nil {
			return err
		}
		_, err = d.send(s.ctx, m, reports, mails, actor, opts.Pause, func(core.AbuseReport) { s.news() })
		return err
	})
}

// Mark implements dashboard.AbuseDesk.
func (s *abuseService) Mark(ctx context.Context, id int64, drop bool) error {
	d, _ := s.desk()
	if err := d.mark(ctx, []int64{id}, drop); err != nil {
		return &dashboard.CodedError{Code: dashboard.CodeHandled, Err: err}
	}
	return nil
}

// Letter implements dashboard.AbuseDesk.
func (s *abuseService) Letter(r core.AbuseReport) (string, error) {
	raw, err := readFileUpTo(r.Letter, maxLetterBytes)
	return string(raw), err
}

// TestMail implements dashboard.AbuseDesk.
func (s *abuseService) TestMail(ctx context.Context, req dashboard.AbuseMailRequest) (dashboard.AbuseMailTestResult, error) {
	d, opts := s.desk()
	return testAbuseMail(ctx, s.key, d.cfg, req, opts)
}

// SendTestLetter implements dashboard.AbuseDesk.
func (s *abuseService) SendTestLetter(ctx context.Context, req dashboard.AbuseMailRequest) error {
	s.mu.Lock()
	now := s.g.nowUTC()
	if !s.letterAt.IsZero() && now.Sub(s.letterAt) < time.Minute {
		s.mu.Unlock()
		return &dashboard.CodedError{Code: dashboard.CodeBusy, Err: errors.New("app: a test letter was sent less than a minute ago")}
	}
	s.letterAt = now
	s.mu.Unlock()

	d, opts := s.desk()
	err := sendTestAbuseLetter(ctx, s.key, d.cfg, req, opts)
	if err != nil { // nothing went out, so a corrected password may be tried at once
		s.mu.Lock()
		s.letterAt = time.Time{}
		s.mu.Unlock()
	}
	return err
}

// SaveMail implements dashboard.AbuseDesk.
func (s *abuseService) SaveMail(ctx context.Context, req dashboard.AbuseMailRequest) error {
	d, opts := s.desk()
	if err := saveAbuseMail(ctx, s.key, d.cfg, req, opts); err != nil {
		return err
	}
	s.news() // desk reads the changed file
	return nil
}

// daily prepares reports once a day while abuse.daily is on, the first time soon after serve starts unless there are new ones.
func (s *abuseService) daily() {
	var last time.Time
	if reports, err := s.store.ListAbuseReports(s.ctx); err == nil && len(reports) > 0 {
		last = reports[0].CreatedAt
	}
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-tick.C:
		}
		d, opts := s.desk()
		hasSources := len(opts.AccessLogs)+len(opts.SSHLogs) > 0 || d.hasRecords(s.ctx)
		if now := s.g.nowUTC(); !d.cfg.Abuse.Daily || !hasSources || now.Sub(last) < 24*time.Hour {
			continue
		}
		err := s.start(dashboard.AbusePreparing, dashboard.AbuseStepRead, func() error {
			out, err := s.prepare(s.ctx, AbuseOptions{})
			if out != nil && len(out.Reports) > 0 {
				s.say(fmt.Sprintf(" KYUU abuse · %d reports wait for you · %s", len(out.Reports), s.g.commandLine("abuse", "list")))
			}
			return err
		})
		if err == nil {
			last = s.g.nowUTC()
		}
	}
}
