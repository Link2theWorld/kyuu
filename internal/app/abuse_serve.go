package app

import (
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
	ctx   context.Context
	stop  context.CancelFunc
	g     GlobalOptions
	store *store.Store
	opts  AbuseOptions // with the logs of the command line
	say   func(string)
	news  func() // the page draws its data again
	wg    sync.WaitGroup

	mu    sync.Mutex
	cfg   *core.Config
	read  fileVersion // of the file that cfg is from
	state dashboard.AbuseState
}

func newAbuseService(ctx context.Context, g GlobalOptions, cfg *core.Config, st *store.Store, opts AbuseOptions, say func(string), news func()) *abuseService {
	g.NonInteractive = true // nobody may look at the terminal
	ctx, stop := context.WithCancel(ctx)
	s := &abuseService{ctx: ctx, stop: stop, g: g, store: st, opts: opts, say: say, news: news, cfg: cfg, read: versionOf(g.configFile())}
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
	opts := s.opts
	opts.AccessLogs = mergeNonEmptyPaths(opts.AccessLogs, s.cfg.AutoDefense.AccessLogPaths)
	opts.SSHLogs = mergeNonEmptyPaths(opts.SSHLogs, s.cfg.AutoDefense.SSHLogPaths)
	return &abuseDesk{s.g, s.cfg, s.store}, opts
}

// start has work done, unless something is being done already. It returns at once.
func (s *abuseService) start(what string, work func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.Working != "" {
		return &dashboard.CodedError{Code: dashboard.CodeBusy, Err: errors.New("app: KYUU is still working on the reports")}
	}
	s.state.Working, s.state.Failed = what, ""
	s.wg.Go(func() {
		err := work()
		s.mu.Lock()
		s.state.Working = ""
		if err != nil {
			s.state.Failed = what
		}
		s.mu.Unlock()
		if err != nil && s.ctx.Err() == nil {
			s.say(" KYUU abuse · error · " + core.SanitizeUntrustedText(err.Error(), 240))
		}
		s.news()
	})
	return nil
}

// State implements dashboard.AbuseDesk.
func (s *abuseService) State() dashboard.AbuseState {
	d, opts := s.desk()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.state
	out.Logs = len(opts.AccessLogs)+len(opts.SSHLogs) > 0
	out.Missing, out.Name, out.From = d.cfg.Abuse.Missing(), d.cfg.Abuse.Name, d.cfg.Abuse.From
	return out
}

// Prepare implements dashboard.AbuseDesk.
func (s *abuseService) Prepare() error {
	return s.start(dashboard.AbusePreparing, func() error {
		_, err := s.prepare()
		return err
	})
}

func (s *abuseService) prepare() (*AbusePrepared, error) {
	d, opts := s.desk()
	out, err := d.prepare(s.ctx, opts)
	if out == nil {
		return nil, err
	}
	s.mu.Lock()
	s.state.Looked, s.state.LeftOut, s.state.Unread = s.g.nowUTC(), nil, out.FailedSources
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
	return s.start(dashboard.AbuseSends, func() error {
		vault, err := openExistingVault(s.g, d.cfg)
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
		if now := s.g.nowUTC(); !d.cfg.Abuse.Daily || len(opts.AccessLogs)+len(opts.SSHLogs) == 0 || now.Sub(last) < 24*time.Hour {
			continue
		}
		err := s.start(dashboard.AbusePreparing, func() error {
			out, err := s.prepare()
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
