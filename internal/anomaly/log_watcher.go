package anomaly

import (
	"bufio"
	"bytes"
	"container/list"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/tarpit"
)

const (
	defaultLogPollInterval = 5 * time.Second
	maxLogLineBytes        = 16 * 1024
	maxLogBytesPerPoll     = 4 * 1024 * 1024
	maxLogLinesPerPoll     = 4096
	maxDrainPasses         = 32
	// maxLogLag is how far Run may fall behind the end of a log, and logTail what it still reads after it gave up on the rest.
	maxLogLag             = 32 * 1024 * 1024
	logTail               = 4 * 1024 * 1024
	defaultSSHWindow      = 2 * time.Hour
	defaultSSHMaxSources  = 4096
	defaultSSHMaxEventsIP = 64
)

var (
	// Common / Combined log format: <ip> <ident> <user> [<time>] "<method> <uri> <proto>" <status> <size> ["<ref>" "<ua>"]
	// A client can send any name for the user, with spaces in it.
	reCLFLine = regexp.MustCompile(`^(\S+)\s+\S+\s+(\S.*?)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)(?:\s+[^"]*)?"\s+(\d{3})\s+(\S+)(?:\s+"([^"]*)"\s+"([^"]*)")?(.*)$`)
	reKVHost  = regexp.MustCompile(`(?:^|\s)host=([^\s"]+)`)
	reKVCT    = regexp.MustCompile(`(?:^|\s)(?:ct|content_type)="?([^"\s;]+)`)
	// The packages of nginx.org add "$http_x_forwarded_for" to the combined format.
	reForwarded = regexp.MustCompile(`^\s+"([0-9a-fA-F.:, ]+)"`)
)

// ErrLogTooLong is the cause of a LogError when Drain stopped before the end of the log.
var ErrLogTooLong = errors.New("anomaly: log is too long")

// ErrLogTooFast is the cause of a LogError when Run left out lines to catch up with a log.
var ErrLogTooFast = errors.New("anomaly: log grows faster than it can be read")

// LogError names a log that was not read, or not to its end, and says why.
type LogError struct {
	Path string
	Err  error
}

// LogErrors is the error of a watcher that read only some of its logs.
type LogErrors []LogError

func (e LogErrors) Error() string {
	parts := make([]string, 0, len(e))
	for _, l := range e {
		parts = append(parts, l.Path+": "+l.Err.Error())
	}
	return "anomaly: logs not read: " + strings.Join(parts, "; ")
}

// LogTailWatcherConfig configures read-only production access & SSH log tailing.
type LogTailWatcherConfig struct {
	AccessLogPaths []string
	SSHLogPaths    []string
	PollInterval   time.Duration
	StartAtEnd     bool // true for `kyuu serve` daemon tailing; false for `kyuu wake --from-access-log`
	TargetID       string
	Correlator     *MultiStageCorrelator
	Clock          func() time.Time
	OnAnomaly      func(context.Context, AnomalyEvent)
	OnKeyLogin     func(context.Context, KeyLogin) // called before the anomalies of the same log
	OnVisitors     func(context.Context, Visitors) // the same, about once an hour for each address
	OnNotice       func(context.Context, Notice)
	DecoyPaths     func(context.Context) ([]string, error) // where KYUU answers itself, asked for before each round
	OnUnread       func(LogError)                          // Run found that it cannot read a log; not repeated until it could read it again
}

// KeyLogin is an SSH login with a key, which nobody gets by guessing.
type KeyLogin struct {
	IP      string
	Account string
	Host    string // the computer that logged it, see MetaLogHost
	At      time.Time
}

type tailFileState struct {
	path              string
	isSSH             bool
	offset            int64
	initialized       bool
	skippingOversized bool
	lastInfo          os.FileInfo

	// Of an access log.
	sites    logSites
	traffic  surgeWatch
	visitors logVisitors
}

// logNews is what lines show besides anomalies.
type logNews struct {
	keyLogins []KeyLogin
	visitors  []Visitors
	notices   []Notice
}

// LogTailWatcher reads Nginx/Caddy access logs (Common, Combined, JSON) and OpenSSH auth logs
// strictly read-only, with inode/log-rotation safety, 16 KiB line bounds, per-tick read caps,
// UA-agnostic low-and-slow behavioral detection, and cross-port multi-stage correlation.
type LogTailWatcher struct {
	pollInterval time.Duration
	startAtEnd   bool
	targetID     string
	clock        func() time.Time
	onAnomaly    func(context.Context, AnomalyEvent)
	onKeyLogin   func(context.Context, KeyLogin)
	onVisitors   func(context.Context, Visitors)
	onNotice     func(context.Context, Notice)
	decoyPaths   func(context.Context) ([]string, error)
	onUnread     func(LogError)
	correlator   *MultiStageCorrelator
	httpDetector *tarpit.CadenceDetector

	mu         sync.Mutex
	files      []*tailFileState
	decoys     map[string]bool // what decoyPaths returned last
	sshLRU     *list.List
	sshSources map[string]*sshSourceWindow
	sshSalt    [16]byte
	news       logNews // of the lines that were read last
}

// NewLogTailWatcher validates paths and creates a read-only production log tailer.
func NewLogTailWatcher(cfg LogTailWatcherConfig) (*LogTailWatcher, error) {
	if len(cfg.AccessLogPaths) == 0 && len(cfg.SSHLogPaths) == 0 {
		return nil, errors.New("anomaly: at least one access_log_path or ssh_log_path is required")
	}
	interval := cfg.PollInterval
	if interval <= 0 {
		interval = defaultLogPollInterval
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	corr := cfg.Correlator
	if corr == nil {
		corr = NewMultiStageCorrelator(CorrelatorConfig{})
	}

	var files []*tailFileState
	// Process SSH logs before access logs so one-shot multi-log correlation primes port-22 stages
	// ahead of web/API events when replaying an attack chain from both log sources.
	for _, raw := range cfg.SSHLogPaths {
		p, err := cleanRegularLogPath(raw)
		if err != nil {
			return nil, err
		}
		files = append(files, &tailFileState{path: p, isSSH: true})
	}
	for _, raw := range cfg.AccessLogPaths {
		p, err := cleanRegularLogPath(raw)
		if err != nil {
			return nil, err
		}
		files = append(files, &tailFileState{path: p, isSSH: false})
	}

	return &LogTailWatcher{
		pollInterval: interval,
		startAtEnd:   cfg.StartAtEnd,
		targetID:     core.SanitizeUntrustedText(strings.TrimSpace(cfg.TargetID), 128),
		clock:        clk,
		onAnomaly:    cfg.OnAnomaly,
		onKeyLogin:   cfg.OnKeyLogin,
		onVisitors:   cfg.OnVisitors,
		onNotice:     cfg.OnNotice,
		decoyPaths:   cfg.DecoyPaths,
		onUnread:     cfg.OnUnread,
		correlator:   corr,
		httpDetector: tarpit.NewCadenceDetector(tarpit.DetectorConfig{ProductionAccessLogMode: true}),
		files:        files,
		sshLRU:       list.New(),
		sshSources:   make(map[string]*sshSourceWindow),
		sshSalt:      newSSHAccountSalt(),
	}, nil
}

// Correlator returns the shared MultiStageCorrelator used by this watcher.
func (w *LogTailWatcher) Correlator() *MultiStageCorrelator {
	return w.correlator
}

// PollOnce reads newly appended log lines (up to per-file byte/line caps; Run goes on to the end), evaluates them
// through low-and-slow HTTP + SSH detectors and the multi-stage correlator, and emits AnomalyEvents.
// Missing log files return gracefully so daemons can start before services rotate or create logs. Other
// logs that cannot be read come back in LogErrors.
func (w *LogTailWatcher) PollOnce(ctx context.Context) (int, error) {
	emitted, unread := w.poll(ctx, time.Time{})
	if err := ctx.Err(); err != nil {
		return emitted, err
	}
	unread = slices.DeleteFunc(unread, func(e LogError) bool { return errors.Is(e.Err, os.ErrNotExist) })
	if len(unread) > 0 {
		return emitted, unread
	}
	return emitted, nil
}

// poll reads the new lines of every log and returns the logs that it could not read. It reads them in turns, up to the
// end or until the time is over.
func (w *LogTailWatcher) poll(ctx context.Context, until time.Time) (int, LogErrors) {
	w.askForDecoys(ctx)
	emitted := 0
	var unread LogErrors
	open := w.files
	for len(open) > 0 {
		var more []*tailFileState
		for _, st := range open {
			if ctx.Err() != nil {
				return emitted, unread
			}
			n, advanced, err := w.pollFile(ctx, st)
			emitted += n
			if err != nil {
				unread = append(unread, LogError{st.path, err})
			} else if advanced {
				more = append(more, st)
			}
		}
		if !time.Now().Before(until) {
			break
		}
		open = more
	}
	return emitted, unread
}

// askForDecoys keeps the paths from before if there is no answer.
func (w *LogTailWatcher) askForDecoys(ctx context.Context) {
	if w.decoyPaths == nil {
		return
	}
	paths, err := w.decoyPaths(ctx)
	if err != nil {
		return
	}
	decoys := make(map[string]bool, len(paths))
	for _, p := range paths {
		decoys[strings.ToLower(p)] = true
	}
	w.mu.Lock()
	w.decoys = decoys
	w.mu.Unlock()
}

// catchUp leaves out what Run will not get to, and returns how much that is. A flood writes a log faster than a small
// server reads it, and what happens now matters more than what happened minutes ago.
func (st *tailFileState) catchUp() int64 {
	info, err := os.Lstat(st.path)
	if err != nil || !st.initialized || !os.SameFile(st.lastInfo, info) || info.Size()-st.offset <= maxLogLag {
		return 0
	}
	left := info.Size() - logTail - st.offset
	st.offset += left
	st.skippingOversized = true // up to the start of a line
	return left
}

// Drain repeatedly polls configured logs until EOF (or bounded pass cap) for one-shot offline replay
// such as `kyuu wake --from-access-log --from-ssh-log`. It reads the logs that it can. A log that is
// missing, unreadable, or longer than the cap comes back in LogErrors.
func (w *LogTailWatcher) Drain(ctx context.Context) (int, error) {
	w.askForDecoys(ctx)
	var unread LogErrors
	total := 0
	open := w.files
	for pass := 0; pass < maxDrainPasses && len(open) > 0; pass++ {
		var advanced []*tailFileState
		for _, st := range open {
			if err := ctx.Err(); err != nil {
				return total, err
			}
			emitted, more, err := w.pollFile(ctx, st)
			total += emitted
			if err != nil {
				unread = append(unread, LogError{st.path, err})
			} else if more {
				advanced = append(advanced, st)
			}
		}
		open = advanced
	}
	for _, st := range open {
		if info, err := os.Stat(st.path); err == nil && info.Size() > st.offset {
			unread = append(unread, LogError{st.path, fmt.Errorf("%w: read the first %d of %d KB", ErrLogTooLong, st.offset>>10, info.Size()>>10)})
		}
	}
	if len(unread) > 0 {
		return total, unread
	}
	return total, nil
}

// Run continuously polls configured access and SSH logs until ctx is canceled.
func (w *LogTailWatcher) Run(ctx context.Context) error {
	reported := make(map[string]bool)
	poll := func() {
		_, unread := w.poll(ctx, time.Now().Add(w.pollInterval/2))
		if ctx.Err() != nil {
			return
		}
		for _, st := range w.files {
			if left := st.catchUp(); left > 0 {
				unread = append(unread, LogError{st.path, fmt.Errorf("%w: left out %d MB", ErrLogTooFast, left>>20)})
			}
		}
		failing := make(map[string]bool)
		for _, e := range unread {
			failing[e.Path] = true
			if !reported[e.Path] && w.onUnread != nil {
				w.onUnread(e)
			}
		}
		reported = failing
	}
	poll()
	ticker := time.NewTicker(w.pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			poll()
		}
	}
}

func (w *LogTailWatcher) pollFile(ctx context.Context, st *tailFileState) (int, bool, error) {
	batch, news, advanced, err := w.readLines(ctx, st)
	for _, l := range news.keyLogins {
		w.onKeyLogin(ctx, l)
	}
	for _, v := range news.visitors {
		w.onVisitors(ctx, v)
	}
	if w.onNotice != nil && ctx.Err() == nil {
		for _, n := range news.notices {
			w.onNotice(ctx, n)
		}
	}
	if w.onAnomaly != nil {
		for _, ev := range batch {
			if ctx.Err() != nil {
				break
			}
			w.onAnomaly(ctx, ev)
		}
	}
	return len(batch), advanced, err
}

// readLines reads what is new in a log and returns what it shows, and whether there may be more.
func (w *LogTailWatcher) readLines(ctx context.Context, st *tailFileState) ([]AnomalyEvent, logNews, bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	batch, advanced, err := w.readFileEvents(ctx, st)
	news := w.news
	w.news = logNews{}
	return batch, news, advanced, err
}

func (w *LogTailWatcher) readFileEvents(ctx context.Context, st *tailFileState) ([]AnomalyEvent, bool, error) {
	// Use Lstat to reject symlinks, FIFOs, devices, and directories without following links.
	info, err := os.Lstat(st.path)
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("anomaly: log path %q is not a regular file", st.path)
	}

	// First observation: optionally jump to EOF in daemon mode so old multi-GB logs aren't replayed.
	if !st.initialized {
		st.initialized = true
		st.lastInfo = info
		if w.startAtEnd {
			st.traffic.start(w.clock())
			st.offset = info.Size()
			st.skippingOversized = false
			if !st.isSSH && w.onVisitors != nil {
				w.lookBack(st, info)
			}
			return nil, false, nil
		}
	} else {
		// Handle logrotate (new inode) or copytruncate (file shrank below offset).
		if st.lastInfo != nil && (!os.SameFile(st.lastInfo, info) || info.Size() < st.offset) {
			st.offset = 0
			st.skippingOversized = false
		}
		st.lastInfo = info
	}

	if info.Size() <= st.offset {
		return nil, false, nil
	}

	f, err := openLog(st.path, info)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = f.Close() }()

	if st.offset > 0 {
		if _, err := f.Seek(st.offset, io.SeekStart); err != nil {
			return nil, false, err
		}
	}

	// Hard-cap total bytes read from disk per poll at maxLogBytesPerPoll so a giant newline-less line
	// can never bypass the per-poll budget or stall the watcher loop.
	limited := io.LimitReader(f, maxLogBytesPerPoll)
	reader := bufio.NewReaderSize(limited, maxLogLineBytes)
	var (
		bytesRead int64
		linesRead int
		batch     []AnomalyEvent
		logins    []AnomalyEvent
	)

	for bytesRead < maxLogBytesPerPoll && linesRead < maxLogLinesPerPoll {
		if err := ctx.Err(); err != nil {
			break
		}
		remainingBudget := int(maxLogBytesPerPoll - bytesRead)
		line, consumed, complete, truncated, readErr := readBoundedLine(reader, maxLogLineBytes, remainingBudget)
		if consumed == 0 && errors.Is(readErr, io.EOF) {
			break
		}
		hitPollBudget := bytesRead+int64(consumed) >= maxLogBytesPerPoll

		if !complete {
			if st.skippingOversized || truncated || consumed > maxLogLineBytes {
				// Oversized or continuing oversized line: advance offset past consumed bytes and stay in skip mode
				// until a newline terminates it, preventing both infinite offset spins and unbounded memory use.
				st.offset += int64(consumed)
				bytesRead += int64(consumed)
				st.skippingOversized = true
				break
			}
			if hitPollBudget {
				// Normal short line straddling the per-poll byte boundary: leave offset at line start for next poll.
				break
			}
			if errors.Is(readErr, io.EOF) && w.startAtEnd {
				// Partial trailing line in streaming daemon mode: wait for writer to finish the newline.
				break
			}
		}

		st.offset += int64(consumed)
		bytesRead += int64(consumed)
		linesRead++

		if st.skippingOversized {
			// Discard the tail of a previously truncated oversized line now that we saw its newline.
			if complete {
				st.skippingOversized = false
			}
			if errors.Is(readErr, io.EOF) || hitPollBudget {
				break
			}
			continue
		}
		if truncated {
			// Oversized complete line (> maxLogLineBytes) is discarded safely without parsing.
			if errors.Is(readErr, io.EOF) || hitPollBudget {
				break
			}
			continue
		}

		trimmed := strings.TrimSpace(string(line))
		if trimmed != "" {
			if st.isSSH {
				if ev, ok := w.processSSHLineLocked(trimmed); ok {
					batch = append(batch, ev)
				}
			} else {
				for _, ev := range w.processAccessLineLocked(trimmed, st) {
					batch = append(batch, ev)
					if login, found := w.recheckSSHLoginsLocked(ev.SourceIP); found {
						logins = keepLatestPerSource(logins, login)
					}
				}
			}
		}
		if errors.Is(readErr, io.EOF) || hitPollBudget {
			break
		}
		if readErr != nil {
			return append(batch, logins...), bytesRead > 0, readErr
		}
	}
	return append(batch, logins...), bytesRead > 0, nil
}

// openLog opens the regular file that info describes, not one that took its place since (symlink/TOCTOU hardening).
func openLog(path string, info os.FileInfo) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err == nil && (!opened.Mode().IsRegular() || !os.SameFile(info, opened)) {
		err = fmt.Errorf("anomaly: opened log %q failed regular-file/inode verification", path)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// readBoundedLine reads one line capped at maxLineBytes memory and maxReadBytes total scan budget.
// When a line exceeds maxLineBytes, truncated is reported as true and excess bytes are discarded up to '\n' or maxReadBytes.
func readBoundedLine(r *bufio.Reader, maxLineBytes, maxReadBytes int) (line []byte, consumed int, complete bool, truncated bool, err error) {
	if maxReadBytes <= 0 {
		return nil, 0, false, false, io.EOF
	}
	var buf []byte
	for {
		frag, rErr := r.ReadSlice('\n')
		consumed += len(frag)
		if consumed > maxLineBytes {
			truncated = true
		}
		if !truncated && len(buf) < maxLineBytes && len(frag) > 0 {
			rem := maxLineBytes - len(buf)
			if len(frag) <= rem {
				buf = append(buf, frag...)
			} else {
				buf = append(buf, frag[:rem]...)
				truncated = true
			}
		}
		if rErr == nil {
			if truncated {
				return nil, consumed, true, true, nil
			}
			return bytes.TrimRight(buf, "\r\n"), consumed, true, false, nil
		}
		if errors.Is(rErr, bufio.ErrBufferFull) {
			truncated = true
			if consumed >= maxReadBytes {
				return nil, consumed, false, true, nil
			}
			continue
		}
		if truncated {
			return nil, consumed, false, true, rErr
		}
		return bytes.TrimRight(buf, "\r\n"), consumed, false, false, rErr
	}
}

type parsedAccessLog struct {
	Timestamp          time.Time
	SourceIP           string
	Host               string
	HasUser            bool
	Method             string
	Path               string
	Query              string
	StatusCode         int
	ResponseBytes      int
	UserAgent          string
	Forwarded          string // the visitor that a proxy names
	ContentType        string
	Upgrade            string
	ProxyBypassHeaders []string
	HasJWTAlgNone      bool
	Markers            tarpit.RequestMarkers
}

func (w *LogTailWatcher) processAccessLineLocked(line string, st *tailFileState) []AnomalyEvent {
	entry, ok := parseAccessLogLine(line, w.clock().UTC())
	if !ok || entry.SourceIP == "" {
		return nil
	}
	w.noteVisitorsLocked(st, entry)
	if entry.StatusCode >= 200 && entry.StatusCode < 300 || entry.StatusCode == http.StatusNotModified {
		st.sites.answered(strings.ToLower(entry.Host), entry.SourceIP)
	}

	payload := tarpit.InspectQuery(entry.Query)
	obs := tarpit.ProbeObservation{
		SourceIP:             entry.SourceIP,
		Timestamp:            entry.Timestamp,
		Method:               entry.Method,
		Path:                 entry.Path,
		UserAgent:            entry.UserAgent,
		ContentType:          entry.ContentType,
		Host:                 entry.Host,
		StatusCode:           entry.StatusCode,
		Upgrade:              entry.Upgrade,
		HasProxyBypassHeader: len(entry.ProxyBypassHeaders) > 0,
		ProxyBypassHeaders:   entry.ProxyBypassHeaders,
		HasJWTAlgNone:        entry.HasJWTAlgNone,
		HasFuzzPayload:       payload.Fuzz,
		HasExploitPayload:    payload.Exploit || tarpit.ContainsExploitMarkers(entry.Path) || tarpit.ContainsExploitMarkers(entry.UserAgent),
		TypedPayload:         payload.Typed,
		SharedSource:         sharedSource(entry.SourceIP),
		Log:                  st.path,
		ResponseBytes:        entry.ResponseBytes,
		HasUser:              entry.HasUser,
		OwnDecoy:             w.decoys[entry.Markers.CanonicalPath],
		Markers:              entry.Markers,
	}
	assessment := w.httpDetector.Observe(obs)
	query := core.SanitizeUntrustedText(entry.Query, 256)
	if payload.Typed != 0 {
		query = "" // FromTarpitObservation reads payload markers without the field they are in
	}

	rec := tarpit.TelemetryRecord{
		ID:             "alog_" + core.ComputeFingerprint("anomaly.access_log", entry.SourceIP, fmt.Sprintf("%d:%s:%s", entry.Timestamp.UnixNano(), entry.Method, entry.Path))[:16],
		RecordedAt:     entry.Timestamp,
		SourceIP:       entry.SourceIP,
		Method:         entry.Method,
		Path:           entry.Path,
		QuerySummary:   query,
		Classification: assessment.Label,
		AgentScore:     assessment.AgentScore,
		ScannerScore:   assessment.ScannerScore,
		Signals:        assessment.Signals,
		StatusCode:     entry.StatusCode,
		Headers: map[string]string{
			"User-Agent":   entry.UserAgent,
			"Host":         entry.Host,
			"Content-Type": entry.ContentType,
		},
	}

	var events []AnomalyEvent
	for _, c := range assessment.Crowds {
		if c.Network.IsValid() {
			events = append(events, crowdEvent(c, entry.Timestamp))
		}
	}
	ev, ok := FromTarpitObservation(rec, &assessment)
	if ok {
		events = append(events, ev)
	}
	notices := accessNotices(&entry, &assessment, &st.traffic)
	if w.signedInWithKeyLocked(entry.SourceIP) {
		notices = slices.DeleteFunc(notices, func(n Notice) bool { return n.Rule == core.RuleLiveGatewayChange })
	}
	host, logHost := core.SanitizeUntrustedText(entry.Host, 128), ""
	if len(events)+len(notices) > 0 {
		if site := st.sites.siteOf(strings.ToLower(entry.Host), entry.SourceIP); !strings.EqualFold(site, entry.Host) {
			logHost = core.SanitizeUntrustedText(site, 128)
		}
	}
	for i := range events {
		ev := &events[i]
		ev.Source = SourceAccessLog
		ev.TargetID = firstNonEmpty(ev.TargetID, w.targetID)
		ev.Hostname = host
		if logHost != "" {
			ev.Metadata[MetaLogHost] = logHost
		}
	}
	for _, n := range notices {
		if n.At.IsZero() {
			n.At = entry.Timestamp
		}
		n.TargetID, n.Hostname, n.LogHost = w.targetID, host, logHost
		w.news.notices = append(w.news.notices, n)
	}
	if !ok {
		return events
	}
	ev = events[len(events)-1]
	if ev.Category == CategoryDistributedReplay {
		ev.SourceCIDR = prefixText(assessment.ReplayNetwork)
	}
	if len(entry.ProxyBypassHeaders) > 0 {
		ev.ProxyBypassHeaders = dedupeSortedStrings(entry.ProxyBypassHeaders, 4)
	}
	own := ev.Signals
	ev = w.correlator.Correlate(ev)
	// The correlator cuts merged signals alphabetically; keep the important ones of this event.
	ev.Signals = boundSignals(append(append([]string(nil), ev.Signals...), own...), maxEventSignals)
	events[len(events)-1] = ev
	return events
}

// cloudNetwork holds addresses that no visitor has: those of load balancers of some clouds, and of Tailscale.
var cloudNetwork = netip.MustParsePrefix("100.64.0.0/10")

// sharedSource reports the address of a proxy in front of the server: one of its own networks, or Cloudflare. A log without
// the addresses of the visitors shows all of them under it.
func sharedSource(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	return addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || cloudNetwork.Contains(addr) ||
		slices.ContainsFunc(core.CloudflareNetworks, func(p netip.Prefix) bool { return p.Contains(addr) })
}

func (w *LogTailWatcher) processSSHLineLocked(line string) (AnomalyEvent, bool) {
	rec, ok := parseSSHAuthLogLine(line, w.clock().UTC())
	if !ok {
		return AnomalyEvent{}, false
	}
	host := core.SanitizeUntrustedText(rec.host, 128)
	if w.onKeyLogin != nil && rec.kind == sshKindAccepted && sshKeyMethod(rec.method) {
		// A line that is read as it is written tells the time better than its text, which has no zone in most logs.
		at := w.clock().UTC()
		if !w.startAtEnd && rec.ts.Before(at) {
			at = rec.ts
		}
		w.news.keyLogins = append(w.news.keyLogins, KeyLogin{IP: rec.ip, Account: sanitizeSSHAccount(rec.user), Host: host, At: at})
	}
	ev, ok := w.processSSHRecordLocked(rec)
	if ok && host != "" {
		ev.Metadata[MetaLogHost] = host
	}
	return ev, ok
}

func (w *LogTailWatcher) processSSHRecordLocked(rec sshAuthRecord) (AnomalyEvent, bool) {
	ip, ts := rec.ip, rec.ts

	win := w.getOrCreateSSHWindowLocked(ip)
	win.prune(ts)
	if rec.kind == sshKindAccepted {
		return w.processSSHAcceptedLocked(win, rec)
	}
	var acct sshAccountDigest
	if rec.kind != sshKindBannerErr || rec.user != "" {
		acct = w.sshAccount(rec.user)
	}
	win.recordFailure(rec, acct)
	attempts := win.attempts()

	var (
		authFails  int
		bannerErrs int
		preauthCnt int
		signals    = []string{signalSSHProbe}
	)
	for _, e := range attempts {
		switch e.kind {
		case sshKindInvalidUser, sshKindFailedAuth:
			authFails += e.count
		case sshKindPreauthClose:
			preauthCnt += e.count
		case sshKindBannerErr:
			bannerErrs += e.count
		}
	}
	if authFails >= 5 || (authFails+preauthCnt) >= 6 {
		signals = append(signals, "ssh_auth_bruteforce")
	}
	if bannerErrs >= 3 {
		signals = append(signals, "ssh_banner_probe")
	}
	hasBackoff := detectSSHAdaptiveBackoff(attempts)
	if hasBackoff {
		signals = append(signals, "ssh_adaptive_backoff")
	}
	multiAccount := len(win.accounts) >= sshMultiAccountMin
	if multiAccount {
		signals = append(signals, signalSSHMultiAccount)
	}

	if openKeyOffer(rec, attempts) {
		return AnomalyEvent{}, false
	}

	// Always prime the multi-stage correlator even on a single polite SSH probe!
	w.correlator.ObserveSSHProbe(ip, ts, signals)

	standaloneTrigger := authFails >= 5 || (authFails+preauthCnt) >= 6 || bannerErrs >= 3 || hasBackoff || multiAccount
	correlatedWeb := w.correlator.followsWebProbe(ip, ts)
	if !standaloneTrigger && !correlatedWeb {
		return AnomalyEvent{}, false
	}

	sev := core.RiskHigh
	conf := 80
	cat := CategoryAuthBruteForce
	if hasBackoff || correlatedWeb {
		cat = CategoryAIPentestAgent
		conf = 86
	}
	if authFails >= 10 || (hasBackoff && correlatedWeb) {
		sev = core.RiskCritical
		conf = 92
	}
	if !win.changed(ts, sev, append([]string{string(cat)}, signals...)) {
		return AnomalyEvent{}, false
	}
	mitre := []string{"T1110", "T1595"}
	if multiAccount {
		mitre = append(mitre, "T1110.003")
	}

	ev := AnomalyEvent{
		ID:             "anom_" + core.ComputeFingerprint("anomaly.ssh_log", ip, fmt.Sprintf("%d:%s", ts.UnixNano(), rec.kind))[:16],
		ObservedAt:     ts,
		Source:         SourceSSHLog,
		Category:       cat,
		Severity:       sev,
		Confidence:     conf,
		SourceIP:       ip,
		SourceVerified: true,
		TargetID:       w.targetID,
		Signals:        dedupeSortedStrings(signals, 16),
		MITRE:          mitre,
		Summary:        formatAnomalySummary(cat, ip, "sshd", signals),
		Metadata: map[string]string{
			"ssh_event_kind":      rec.kind,
			"ssh_window_count":    strconv.Itoa(len(win.events)),
			"ssh_failed_accounts": strconv.Itoa(len(win.accounts)),
		},
	}
	ev = w.correlator.Correlate(ev)
	return ev, true
}

func (w *LogTailWatcher) getOrCreateSSHWindowLocked(ip string) *sshSourceWindow {
	client := core.ClientKey(ip)
	if existing, ok := w.sshSources[client]; ok {
		w.sshLRU.MoveToFront(existing.lruElem)
		return existing
	}
	if len(w.sshSources) >= defaultSSHMaxSources {
		if tail := w.sshLRU.Back(); tail != nil {
			evicted := tail.Value.(*sshSourceWindow)
			w.sshLRU.Remove(tail)
			delete(w.sshSources, evicted.client)
		}
	}
	win := &sshSourceWindow{client: client}
	win.lruElem = w.sshLRU.PushFront(win)
	w.sshSources[client] = win
	return win
}

// detectSSHAdaptiveBackoff catches an AI agent backing off its SSH probe cadence after hitting
// early preauth/banner drops (initial fast gap <= 2s followed by >= 3 slower probes >= 2.5x slower and >= 3s median).
func detectSSHAdaptiveBackoff(events []sshProbeEntry) bool {
	if len(events) < 6 {
		return false
	}
	var deltas []time.Duration
	for i := 1; i < len(events); i++ {
		d := events[i].ts.Sub(events[i-1].ts)
		if d >= 0 {
			deltas = append(deltas, d)
		}
	}
	if len(deltas) < 5 {
		return false
	}
	split := len(deltas) / 2
	pre := append([]time.Duration(nil), deltas[:split]...)
	post := append([]time.Duration(nil), deltas[split:]...)
	sort.Slice(pre, func(i, j int) bool { return pre[i] < pre[j] })
	sort.Slice(post, func(i, j int) bool { return post[i] < post[j] })
	preMed := pre[len(pre)/2]
	postMed := post[len(post)/2]
	if postMed < 3*time.Second || preMed > 2*time.Second {
		return false
	}
	floor := preMed
	if floor < 100*time.Millisecond {
		floor = 100 * time.Millisecond
	}
	return float64(postMed) >= float64(floor)*2.5
}

func parseAccessLogLine(line string, fallbackNow time.Time) (parsedAccessLog, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return parsedAccessLog{}, false
	}
	if strings.HasPrefix(trimmed, "{") {
		return parseJSONAccessLogLine(trimmed, fallbackNow)
	}
	return parseCLFAccessLogLine(trimmed, fallbackNow)
}

func parseJSONAccessLogLine(line string, fallbackNow time.Time) (parsedAccessLog, bool) {
	var raw map[string]any
	if err := json.Unmarshal([]byte(line), &raw); err != nil || len(raw) == 0 {
		return parsedAccessLog{}, false
	}

	out := parsedAccessLog{
		Timestamp: fallbackNow,
	}

	// Parse timestamp from Caddy numeric `ts` (Unix float) or RFC3339 `time` / `time_iso8601` / `timestamp`.
	if tsNum, ok := raw["ts"].(float64); ok && tsNum > 1e8 {
		sec := int64(tsNum)
		nsec := int64((tsNum - float64(sec)) * 1e9)
		out.Timestamp = time.Unix(sec, nsec).UTC()
	} else {
		for _, k := range []string{"time", "time_iso8601", "timestamp", "ts"} {
			if s, ok := raw[k].(string); ok && strings.TrimSpace(s) != "" {
				if parsed, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(s)); err == nil {
					out.Timestamp = parsed.UTC()
					break
				}
			}
		}
	}

	// Status code, and the size of the answer.
	if st, ok := anyToInt(raw["status"]); ok {
		out.StatusCode = st
	}
	for _, k := range []string{"size", "body_bytes_sent", "bytes_sent", "bytes"} {
		if n, ok := anyToInt(raw[k]); ok {
			out.ResponseBytes = n
			break
		}
	}
	user := stringField(raw, "remote_user", "user_id")
	out.HasUser = user != "" && user != "-"

	// Caddy nested `request` object vs flat Nginx JSON fields.
	reqMap, _ := raw["request"].(map[string]any)
	hdrs := http.Header{}

	if reqMap != nil {
		out.SourceIP = extractIPField(reqMap, "client_ip", "remote_ip", "remote_addr")
		out.Host = stringField(reqMap, "host")
		out.Method = strings.ToUpper(stringField(reqMap, "method"))
		rawURI := stringField(reqMap, "uri", "path")
		out.Path, out.Query = splitPathQuery(rawURI)
		if hMap, ok := reqMap["headers"].(map[string]any); ok {
			for k, v := range hMap {
				if val := firstHeaderValue(v); val != "" {
					hdrs.Set(k, val)
				}
			}
		}
	}

	if out.SourceIP == "" {
		out.SourceIP = extractIPField(raw, "remote_addr", "client_ip", "remote_ip", "source_ip")
	}
	if out.Host == "" {
		out.Host = stringField(raw, "host", "http_host", "server_name")
	}
	if out.Method == "" {
		out.Method = strings.ToUpper(stringField(raw, "method", "request_method"))
	}
	if out.Path == "" {
		rawURI := stringField(raw, "uri", "request_uri", "path")
		if rawURI == "" {
			// Nginx `$request` format: "GET /api/v1/items?a=1 HTTP/1.1"
			if reqLine := stringField(raw, "request"); reqLine != "" {
				parts := strings.Fields(reqLine)
				if len(parts) >= 2 {
					if out.Method == "" {
						out.Method = strings.ToUpper(parts[0])
					}
					rawURI = parts[1]
				}
			}
		}
		out.Path, out.Query = splitPathQuery(rawURI)
	}

	if out.UserAgent == "" {
		out.UserAgent = firstNonEmpty(hdrs.Get("User-Agent"), stringField(raw, "http_user_agent", "user_agent"))
	}
	if out.ContentType == "" {
		out.ContentType = firstNonEmpty(hdrs.Get("Content-Type"), stringField(raw, "content_type", "http_content_type"))
	}
	out.Upgrade = firstNonEmpty(hdrs.Get("Upgrade"), stringField(raw, "http_upgrade", "upgrade"))

	// Flat Nginx JSON proxy-bypass headers.
	if v := stringField(raw, "http_x_original_url", "x_original_url"); v != "" {
		hdrs.Set("X-Original-URL", v)
	}
	if v := stringField(raw, "http_x_rewrite_url", "x_rewrite_url"); v != "" {
		hdrs.Set("X-Rewrite-URL", v)
	}
	if v := stringField(raw, "http_x_forwarded_host", "x_forwarded_host"); v != "" {
		hdrs.Set("X-Forwarded-Host", v)
	}
	out.ProxyBypassHeaders = tarpit.DetectProxyBypassHeaders(hdrs, out.Host)

	// Inspect JWT alg=none strictly in memory without ever storing or logging raw Authorization header!
	authVal := firstNonEmpty(hdrs.Get("Authorization"), stringField(raw, "http_authorization", "authorization"))
	if authVal != "" {
		out.HasJWTAlgNone = tarpit.IsJWTAlgNoneHeader(authVal)
	} else if algFlag, ok := raw["jwt_alg_none"].(bool); ok && algFlag {
		out.HasJWTAlgNone = true
	}

	if out.SourceIP == "" || out.Path == "" {
		return parsedAccessLog{}, false
	}

	// $request_uri and Caddy's uri keep the target as received; $uri is already normalized.
	rawTarget := firstNonEmpty(stringField(raw, "request_uri"), stringField(reqMap, "uri"))
	if rawTarget == "" {
		if parts := strings.Fields(stringField(raw, "request")); len(parts) >= 2 {
			rawTarget = parts[1]
		}
	}
	if rawTarget == "" {
		rawTarget = out.Path + "?" + firstNonEmpty(out.Query, stringField(raw, "args", "query_string"))
	}
	// Flat Nginx JSON names request headers http_<name>.
	for k := range raw {
		if name, ok := strings.CutPrefix(strings.ToLower(k), "http_"); ok {
			if v := stringField(raw, k); v != "" {
				hdrs.Set(strings.ReplaceAll(name, "_", "-"), v)
			}
		}
	}
	out.Forwarded = forwardedFor(hdrs.Get("X-Forwarded-For"))
	out.Markers = tarpit.InspectRequest(tarpit.RequestInspection{RawTarget: rawTarget, Host: out.Host, Header: hdrs})
	return out, true
}

func parseCLFAccessLogLine(line string, fallbackNow time.Time) (parsedAccessLog, bool) {
	m := reCLFLine.FindStringSubmatch(line)
	if m == nil {
		return parsedAccessLog{}, false
	}
	ip := normalizeSourceIP(stripHostPort(m[1]))
	if ip == "" {
		return parsedAccessLog{}, false
	}
	ts := fallbackNow
	if parsed, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[3]); err == nil {
		ts = parsed.UTC()
	}
	status, _ := strconv.Atoi(m[6])
	size, _ := strconv.Atoi(m[7]) // "-" without an answer
	path, query := splitPathQuery(m[5])
	ua, extra := m[9], m[10]
	host := ""
	if hm := reKVHost.FindStringSubmatch(extra); len(hm) >= 2 {
		host = hm[1]
	}
	ct := ""
	if cm := reKVCT.FindStringSubmatch(extra); len(cm) >= 2 {
		ct = cm[1]
	}
	forwarded := ""
	if fm := reForwarded.FindStringSubmatch(extra); len(fm) >= 2 {
		forwarded = forwardedFor(fm[1])
	}
	return parsedAccessLog{
		Timestamp:     ts,
		SourceIP:      ip,
		HasUser:       m[2] != "-" && m[2] != `""`,
		Host:          host,
		Method:        m[4],
		Path:          path,
		Query:         query,
		StatusCode:    status,
		ResponseBytes: size,
		UserAgent:     ua,
		Forwarded:     forwarded,
		ContentType:   ct,
		Markers: tarpit.InspectRequest(tarpit.RequestInspection{
			RawTarget: m[5],
			Host:      host,
			Header:    http.Header{"Referer": {m[8]}, "User-Agent": {ua}},
		}),
	}, true
}

func cleanRegularLogPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", errors.New("anomaly: log path cannot be empty")
	}
	if strings.Contains(p, "..") || strings.ContainsAny(p, "\x00\r\n\t;|&$`'\"\\") {
		return "", fmt.Errorf("anomaly: log path %q contains forbidden characters", p)
	}
	return filepath.Clean(p), nil
}

func splitPathQuery(rawURI string) (path, query string) {
	path, query, _ = strings.Cut(tarpit.OriginForm(rawURI), "?")
	return path, query
}

func stripHostPort(raw string) string {
	s := strings.TrimSpace(strings.TrimSuffix(raw, ","))
	if strings.HasPrefix(s, "[") {
		if end := strings.IndexByte(s, ']'); end > 0 {
			return s[1:end]
		}
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String()
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().String()
	}
	if colon := strings.LastIndexByte(s, ':'); colon > 0 && strings.Count(s, ":") == 1 {
		return s[:colon]
	}
	return s
}

func extractIPField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s := stringField(m, k); s != "" {
			if ip := normalizeSourceIP(stripHostPort(s)); ip != "" {
				return ip
			}
		}
	}
	return ""
}

func stringField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func firstHeaderValue(v any) string {
	switch tv := v.(type) {
	case string:
		return strings.TrimSpace(tv)
	case []any:
		for _, item := range tv {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func anyToInt(v any) (int, bool) {
	switch tv := v.(type) {
	case float64:
		return int(tv), true
	case int:
		return tv, true
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(tv)); err == nil {
			return n, true
		}
	}
	return 0, false
}
