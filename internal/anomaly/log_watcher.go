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
	maxLogLineBytes        = 1024 * 1024 // servers accept requests of tens of kilobytes, and write four bytes for some of them
	logBuffer              = 64 * 1024
	maxLogBytesPerPoll     = 4 * 1024 * 1024
	maxLogLinesPerPoll     = 4096
	maxDrainPasses         = 32
	// maxLogLag is how far Run may fall behind the end of a log, and logTail what it still reads after it gave up on the rest.
	maxLogLag             = 32 * 1024 * 1024
	logTail               = 4 * 1024 * 1024
	logSample             = 256 * 1024 // to learn the format of a log from
	defaultSSHWindow      = 2 * time.Hour
	defaultSSHMaxSources  = 4096
	defaultSSHMaxEventsIP = 64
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
	OnOwnVisit     func(context.Context, Visitors)                // the request with the mark of ExpectVisit, from the address that the log has for it
	OnFlooder      func(context.Context, Flooder)                 // at most once a minute for each client
	DecoyPaths     func(context.Context) ([]string, error)        // where KYUU answers itself, asked for before each round
	BlockedBefore  func(context.Context) (map[string]bool, error) // by core.ClientKey, asked for before each round too
	OnUnread       func(LogError)                                 // Run found that it cannot read a log; not repeated until it could read it again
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
	tail              []byte // the last bytes before offset
	initialized       bool
	skippingOversized bool
	lastInfo          os.FileInfo

	// Of an access log.
	format   logFormat
	sites    logSites
	headers  siteHeaders
	traffic  surgeWatch
	visitors logVisitors
}

// logNews is what lines show besides anomalies.
type logNews struct {
	keyLogins []KeyLogin
	visitors  []Visitors
	notices   []Notice
	flooders  []Flooder
	ownVisits []Visitors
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
	onFlooder    func(context.Context, Flooder)
	onOwnVisit   func(context.Context, Visitors)
	decoyPaths   func(context.Context) ([]string, error)

	blockedBefore func(context.Context) (map[string]bool, error)
	onUnread      func(LogError)
	correlator    *MultiStageCorrelator
	httpDetector  *tarpit.CadenceDetector

	mu         sync.Mutex
	files      []*tailFileState
	decoys     map[string]bool // what decoyPaths returned last
	blocked    map[string]bool // the same of blockedBefore
	visit      string          // see ExpectVisit
	unread     []LogError      // see Unread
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
		onFlooder:    cfg.OnFlooder,
		onOwnVisit:   cfg.OnOwnVisit,
		decoyPaths:   cfg.DecoyPaths,

		blockedBefore: cfg.BlockedBefore,
		onUnread:      cfg.OnUnread,
		correlator:    corr,
		httpDetector:  tarpit.NewCadenceDetector(tarpit.DetectorConfig{ProductionAccessLogMode: true}),
		files:         files,
		sshLRU:        list.New(),
		sshSources:    make(map[string]*sshSourceWindow),
		sshSalt:       newSSHAccountSalt(),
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
	w.askForBlocked(ctx)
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

// ExpectVisit tells the watcher the query of a request that KYUU is about to send to the sites itself. The address that a
// log has for it is the one of KYUU, or of a proxy that hides all visitors from the log.
func (w *LogTailWatcher) ExpectVisit(query string) {
	w.mu.Lock()
	w.visit = query
	w.mu.Unlock()
}

// askForBlocked keeps the sources from before if there is no answer.
func (w *LogTailWatcher) askForBlocked(ctx context.Context) {
	if w.blockedBefore == nil {
		return
	}
	if blocked, err := w.blockedBefore(ctx); err == nil {
		w.mu.Lock()
		w.blocked = blocked
		w.mu.Unlock()
	}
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

func (st *tailFileState) unknownFormat(min int) bool { return !st.isSSH && st.format.unknown(min) }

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
	w.askForBlocked(ctx)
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
	for _, st := range w.files {
		if st.unknownFormat(1) {
			unread = append(unread, LogError{st.path, ErrLogFormat})
			continue
		}
		if info, err := os.Stat(st.path); slices.Contains(open, st) && err == nil && info.Size() > st.offset {
			unread = append(unread, LogError{st.path, fmt.Errorf("%w: read the first %d of %d KB", ErrLogTooLong, st.offset>>10, info.Size()>>10)})
		}
	}
	if len(unread) > 0 {
		return total, unread
	}
	return total, nil
}

// Unread returns the logs that Run could not read the last time it tried.
func (w *LogTailWatcher) Unread() []LogError {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.unread)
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
			if st.unknownFormat(unknownLines) {
				unread = append(unread, LogError{st.path, ErrLogFormat})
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
		w.mu.Lock()
		w.unread = unread
		w.mu.Unlock()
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
	for _, v := range news.ownVisits {
		if w.onOwnVisit != nil {
			w.onOwnVisit(ctx, v)
		}
	}
	for _, f := range news.flooders {
		if w.onFlooder != nil && ctx.Err() == nil {
			w.onFlooder(ctx, f)
		}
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
			if f, err := openLog(st.path, info); err == nil {
				st.remember(f)
				_ = f.Close()
			}
			if !st.isSSH {
				w.learnFormat(st, info, max(0, info.Size()-logSample))
				if w.onVisitors != nil {
					w.lookBack(st, info)
				}
			}
			return nil, false, nil
		}
		if !st.isSSH {
			w.learnFormat(st, info, 0)
		}
	} else {
		// Handle logrotate (new inode) or copytruncate (file shrank below offset).
		if st.lastInfo != nil && (!os.SameFile(st.lastInfo, info) && !st.copiedTo(info) || info.Size() < st.offset) {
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
	defer func() { st.remember(f) }()

	if st.offset > 0 {
		if _, err := f.Seek(st.offset, io.SeekStart); err != nil {
			return nil, false, err
		}
	}

	// Hard-cap total bytes read from disk per poll at maxLogBytesPerPoll so a giant newline-less line
	// can never bypass the per-poll budget or stall the watcher loop.
	limited := io.LimitReader(f, maxLogBytesPerPoll)
	reader := bufio.NewReaderSize(limited, logBuffer)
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
					if ev.AskFirst == core.AskUnsureSource {
						continue
					}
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

// remember keeps the end of what was read of the log.
func (st *tailFileState) remember(f *os.File) {
	st.tail = make([]byte, min(st.offset, 256))
	if _, err := f.ReadAt(st.tail, st.offset-int64(len(st.tail))); err != nil {
		st.tail = nil
	}
}

// copiedTo reports whether a new file holds what was read before, as a log does that rsync brings from another server. Its
// lines are not new.
func (st *tailFileState) copiedTo(info os.FileInfo) bool {
	if len(st.tail) == 0 || info.Size() < st.offset {
		return false
	}
	f, err := openLog(st.path, info)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	again := make([]byte, len(st.tail))
	_, err = f.ReadAt(again, st.offset-int64(len(again)))
	return err == nil && bytes.Equal(again, st.tail)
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

// learnFormat reads some lines of an access log to know how to read the others, and what is usual in them.
func (w *LogTailWatcher) learnFormat(st *tailFileState, info os.FileInfo, from int64) {
	f, err := openLog(st.path, info)
	if err != nil {
		return // reported when the log is read
	}
	defer func() { _ = f.Close() }()
	sample := make([]byte, min(logSample, info.Size()-from))
	n, _ := f.ReadAt(sample, from)
	lines := bytes.Split(sample[:n], []byte("\n"))
	if from > 0 {
		lines = lines[1:] // the end of a line
	}
	for _, line := range lines[:max(0, len(lines)-1)] {
		if e, ok := st.format.parse(string(line), w.clock().UTC()); ok {
			st.headers.tried(strings.ToLower(e.Host), &e)
		}
	}
	st.format.requests, st.format.others = 0, 0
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
	Timestamp     time.Time
	SourceIP      string
	Unsure        bool // someone else may have sent the request
	Host          string
	HasUser       bool
	Method        string
	Path          string
	Query         string
	StatusCode    int
	ResponseBytes int
	UserAgent     string
	Forwarded     string // the visitor that a proxy names
	Peer          string // who connected, when the line has that next to SourceIP
	ContentType   string
	Upgrade       string
	HasJWTAlgNone bool
	Markers       tarpit.RequestMarkers
	names         otherNames
}

func (w *LogTailWatcher) processAccessLineLocked(line string, st *tailFileState) []AnomalyEvent {
	entry, ok := st.format.parse(line, w.clock().UTC())
	if !ok || entry.SourceIP == "" {
		return nil
	}
	if w.visit != "" && entry.Query == w.visit {
		if !entry.Unsure && !sharedSource(entry.SourceIP) {
			w.news.ownVisits = append(w.news.ownVisits, Visitors{IP: core.ClientKey(entry.SourceIP), At: entry.Timestamp})
		}
		return nil
	}
	w.noteVisitorsLocked(st, entry)
	if entry.StatusCode >= 200 && entry.StatusCode < 300 || entry.StatusCode == http.StatusNotModified {
		st.sites.answered(strings.ToLower(entry.Host), entry.SourceIP)
	}

	payload := tarpit.InspectPayload(entry.Path, entry.Query, entry.UserAgent, entry.StatusCode)
	site := st.sites.siteOf(strings.ToLower(entry.Host), entry.SourceIP)
	bypassHeaders := st.headers.tried(site, &entry)
	obs := tarpit.ProbeObservation{
		SourceIP:           entry.SourceIP,
		Timestamp:          entry.Timestamp,
		Method:             entry.Method,
		Path:               entry.Path,
		UserAgent:          entry.UserAgent,
		ContentType:        entry.ContentType,
		Host:               entry.Host,
		StatusCode:         entry.StatusCode,
		Upgrade:            entry.Upgrade,
		ProxyBypassHeaders: bypassHeaders,
		HasJWTAlgNone:      entry.HasJWTAlgNone,
		HasFuzzPayload:     payload.Fuzz,
		HasExploitPayload:  payload.Exploit,
		Words:              payload.Words,
		TypedPayload:       payload.Typed,
		TypedKinds:         payload.TypedKinds,
		SharedSource:       sharedSource(entry.SourceIP),
		Log:                st.path,
		ResponseBytes:      entry.ResponseBytes,
		HasUser:            entry.HasUser,
		OwnDecoy:           w.decoys[entry.Markers.FilePath()],
		Site:               site,
		Unsure:             entry.Unsure,
		Markers:            entry.Markers,
	}
	assessment := w.httpDetector.Observe(obs)
	if w.blocked[core.ClientKey(entry.SourceIP)] && (payload.Exploit || tarpit.NobodyAsks(entry.Method, entry.Path, entry.StatusCode, entry.Markers)) {
		assessment.Signals = append(assessment.Signals, signalBlockedBefore)
	}
	rec := tarpit.TelemetryRecord{
		ID:             "alog_" + core.ComputeFingerprint("anomaly.access_log", entry.SourceIP, fmt.Sprintf("%d:%s:%s", entry.Timestamp.UnixNano(), entry.Method, entry.Path))[:16],
		RecordedAt:     entry.Timestamp,
		SourceIP:       entry.SourceIP,
		Method:         entry.Method,
		Path:           entry.Path,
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
	ev, ok := fromObservation(rec, &assessment, false) // the assessment tells of payloads
	if ok {
		events = append(events, ev)
	}
	notices := accessNotices(&entry, &assessment)
	busy, surges, flood := st.traffic.observe(entry.Timestamp, entry.SourceIP, entry.StatusCode, func() tarpit.VisitKind {
		return tarpit.KindOfVisit(entry.Path, entry.Markers)
	})
	if surges {
		notices = append(notices, surgeNotice(busy))
	}
	if !entry.Unsure && w.signedInWithKeyLocked(entry.SourceIP) {
		notices = slices.DeleteFunc(notices, func(n Notice) bool { return n.Rule == core.RuleLiveGatewayChange })
	}
	host, logHost := core.SanitizeUntrustedText(entry.Host, 128), ""
	if len(events)+len(notices)+flood > 0 && !strings.EqualFold(site, entry.Host) {
		logHost = core.SanitizeUntrustedText(site, 128)
	}
	if flood > 0 && !entry.Unsure {
		w.news.flooders = append(w.news.flooders, Flooder{
			Client: core.ClientKey(entry.SourceIP), At: entry.Timestamp, TargetID: w.targetID, Hostname: host, LogHost: logHost, Requests: flood,
			Through: entry.through(), Peer: entry.Peer,
		})
	}
	for i := range events {
		ev := &events[i]
		ev.Source = SourceAccessLog
		ev.TargetID = firstNonEmpty(ev.TargetID, w.targetID)
		ev.Hostname = host
		if entry.Unsure {
			ev.AskFirst = core.AskUnsureSource
		}
		ev.Through, ev.Peer = entry.through(), entry.Peer
		if logHost != "" {
			ev.Metadata[MetaLogHost] = logHost
		}
	}
	for _, n := range notices {
		if n.At.IsZero() {
			n.At = entry.Timestamp
		}
		n.TargetID, n.Hostname, n.LogHost, n.Log = w.targetID, host, logHost, st.path
		w.news.notices = append(w.news.notices, n)
	}
	if !ok {
		return events
	}
	ev = events[len(events)-1]
	if ev.Category == CategoryDistributedReplay {
		ev.SourceCIDR = prefixText(assessment.ReplayNetwork)
	}
	if len(bypassHeaders) > 0 {
		ev.ProxyBypassHeaders = dedupeSortedStrings(bypassHeaders, 4)
	}
	own := ev.Signals
	ev = w.correlator.Correlate(ev)
	// The correlator cuts merged signals alphabetically; keep the important ones of this event.
	ev.Signals = boundSignals(append(append([]string(nil), ev.Signals...), own...), maxEventSignals)
	events[len(events)-1] = ev
	return events
}

// through returns how the request reached the site, as far as its line tells. The firewall of the server sees a client who
// comes through a proxy on the same machine.
func (e *parsedAccessLog) through() Through {
	peer, err := netip.ParseAddr(e.Peer)
	switch {
	case sharedSource(e.SourceIP):
		return ThroughHidden
	case err != nil || e.Peer == e.SourceIP || peer.IsLoopback():
		return ""
	case core.OfCloudflare(peer):
		return ThroughCloudflare
	case sharedSource(e.Peer):
		return ThroughProxy
	}
	return ""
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
	return addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || cloudNetwork.Contains(addr) || core.OfCloudflare(addr)
}

func (w *LogTailWatcher) processSSHLineLocked(line string) (AnomalyEvent, bool) {
	rec, ok := parseSSHAuthLogLine(line, w.clock().UTC())
	if !ok {
		return AnomalyEvent{}, false
	}
	if w.startAtEnd && noZone(line) {
		// The line was written just now, so the zone of the server is what its time is off by.
		rec.ts = rec.ts.Add(w.clock().Sub(rec.ts).Round(30 * time.Minute))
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
	onlyKeys, known := win.onlyKeys(), win.knownAccount()

	var (
		authFails  int
		bannerErrs int
		preauthCnt int
		signals    = []string{signalSSHProbe}
	)
	for _, e := range attempts {
		if onlyKeys && e.account != (sshAccountDigest{}) {
			continue
		}
		switch e.kind {
		case sshKindInvalidUser, sshKindFailedAuth:
			authFails += e.count
		case sshKindPreauthClose:
			preauthCnt += e.count
		case sshKindBannerErr:
			if e.account != (sshAccountDigest{}) { // others look whether the port answers, as monitors do
				bannerErrs += e.count
			}
		}
	}
	// Some try once an hour, for days.
	guessing := authFails >= 5 || (authFails+preauthCnt) >= 6 || len(win.unknown) >= sshRunMinFailures
	if guessing {
		signals = append(signals, "ssh_auth_bruteforce")
	}
	if bannerErrs >= 3 {
		signals = append(signals, "ssh_banner_probe")
	}
	hasBackoff := !onlyKeys && !known && len(win.accounts) > 0 && detectSSHAdaptiveBackoff(attempts)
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
	if known {
		w.correlator.ObserveSSHProbe(ip, ts, []string{signalSSHProbe})
	} else {
		w.correlator.ObserveSSHProbe(ip, ts, signals)
	}

	standaloneTrigger := guessing || bannerErrs >= 3 || hasBackoff || multiAccount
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
	var ask core.AskReason
	if known && !correlatedWeb {
		ask = core.AskKnownAccount
	}
	if !win.changed(ts, sev, append([]string{string(cat), "ask:" + string(ask)}, signals...)) {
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
		AskFirst: ask,
	}
	if ask != "" {
		return ev, true // the owner is no stage of an attack
	}
	return w.correlator.Correlate(ev), true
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
		out.Peer = extractIPField(reqMap, "remote_ip")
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
		out.Peer = extractIPField(raw, "realip_remote_addr")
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

	// Flat Nginx JSON names a header http_x_... or x_..., and can have "-" for one that the request did not have.
	header := func(name, field string) string {
		v := firstNonEmpty(hdrs.Get(name), stringField(raw, "http_"+field, field))
		if v == "" || v == "-" {
			return ""
		}
		hdrs.Set(name, v)
		return v
	}
	out.names = otherNames{
		logged:        true,
		originalURL:   header("X-Original-URL", "x_original_url"),
		rewriteURL:    header("X-Rewrite-URL", "x_rewrite_url"),
		forwardedHost: header("X-Forwarded-Host", "x_forwarded_host"),
	}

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
